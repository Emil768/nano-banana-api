begin;

-- Атомарные счётчики ПОПЫТОК поиска и учёт стоимости провайдера поиска по проектам.
-- Сырые запросы, фрагменты и user_id здесь не хранятся: пользователь — HMAC-хеш (subject_hash).
-- Расходы на Yandex Search API (RUB) лежат отдельно от токенов LaoZhang (USD/cost_usd, api_usage).

create table if not exists public.web_search_quota_counters (
  scope text not null,
  bucket text not null,
  count integer not null default 0,
  updated_at timestamptz not null default now(),
  primary key (scope, bucket)
);

create table if not exists public.web_search_attempts (
  project text not null,
  request_id text not null,
  created_at timestamptz not null default now(),
  primary key (project, request_id)
);

alter table public.web_search_attempts add column if not exists status text;
alter table public.web_search_attempts add column if not exists latency_ms integer;
alter table public.web_search_attempts add column if not exists sources_count integer not null default 0;
alter table public.web_search_attempts add column if not exists provider_called boolean not null default false;
alter table public.web_search_attempts add column if not exists cost_rub numeric(10, 4) not null default 0;
alter table public.web_search_attempts add column if not exists tariff_bucket text;
alter table public.web_search_attempts add column if not exists finished_at timestamptz;

create index if not exists web_search_attempts_project_created_idx
  on public.web_search_attempts (project, created_at);

alter table public.web_search_quota_counters enable row level security;
alter table public.web_search_attempts enable row level security;
revoke all on public.web_search_quota_counters from public, anon, authenticated;
revoke all on public.web_search_attempts from public, anon, authenticated;
grant select, insert, update, delete on public.web_search_quota_counters to service_role;
grant select, insert, update, delete on public.web_search_attempts to service_role;

drop function if exists public.web_search_consume_quota(text, text, text, integer, integer, integer);

create or replace function public.web_search_consume_quota(
  p_project text,
  p_subject_hash text,
  p_request_id text,
  p_user_daily_limit integer,
  p_project_total_limit integer,
  p_global_total_limit integer,
  p_subject_scope text default 'day',
  p_project_scope text default 'total'
)
returns jsonb language plpgsql set search_path = pg_catalog, public as $$
declare
  v_day text := (now() at time zone 'Europe/Moscow')::date::text;
  v_session_mode boolean := p_subject_scope = 'session';
  v_project_day_mode boolean := p_project_scope = 'day';
  v_user_scope text := case when p_subject_scope = 'session' then 'user_session' else 'user_day' end;
  v_project_scope text := case when p_project_scope = 'day' then 'project_day' else 'project_total' end;
  v_user_bucket text;
  v_project_bucket text;
  v_user_count integer;
  v_project_count integer;
  v_global_count integer;
begin
  if coalesce(p_project, '') = '' or coalesce(p_subject_hash, '') = '' or coalesce(p_request_id, '') = '' then
    return jsonb_build_object('allowed', false, 'reason', 'invalid_input');
  end if;

  -- Сериализуем проверку и инкремент всех счётчиков: гонки двух параллельных запросов исключены.
  perform pg_advisory_xact_lock(hashtextextended('web-search-quota-pilot', 0));

  if exists (
    select 1 from public.web_search_attempts
    where project = p_project and request_id = p_request_id
  ) then
    return jsonb_build_object('allowed', false, 'reason', 'duplicate_request');
  end if;

  v_user_bucket := case when v_session_mode
    then p_project || ':' || p_subject_hash
    else p_project || ':' || p_subject_hash || ':' || v_day
  end;
  v_project_bucket := case when v_project_day_mode
    then p_project || ':' || v_day
    else p_project
  end;

  select coalesce(max(count), 0) into v_user_count
    from public.web_search_quota_counters
    where scope = v_user_scope and bucket = v_user_bucket;

  select coalesce(max(count), 0) into v_project_count
    from public.web_search_quota_counters
    where scope = v_project_scope and bucket = v_project_bucket;

  select coalesce(max(count), 0) into v_global_count
    from public.web_search_quota_counters
    where scope = 'global_total' and bucket = 'pilot';

  if v_user_count >= greatest(1, coalesce(p_user_daily_limit, 3)) then
    return jsonb_build_object('allowed', false, 'reason',
      case when v_session_mode then 'quota_user_session' else 'quota_user_daily' end);
  end if;
  if coalesce(p_project_total_limit, 0) > 0 and v_project_count >= p_project_total_limit then
    return jsonb_build_object('allowed', false, 'reason',
      case when v_project_day_mode then 'quota_project_day' else 'quota_project_total' end);
  end if;
  if coalesce(p_global_total_limit, 0) > 0 and v_global_count >= p_global_total_limit then
    return jsonb_build_object('allowed', false, 'reason', 'quota_total');
  end if;

  insert into public.web_search_quota_counters (scope, bucket, count, updated_at)
    values (v_user_scope, v_user_bucket, 1, now())
    on conflict (scope, bucket)
    do update set count = public.web_search_quota_counters.count + 1, updated_at = now();

  if coalesce(p_project_total_limit, 0) > 0 then
    insert into public.web_search_quota_counters (scope, bucket, count, updated_at)
      values (v_project_scope, v_project_bucket, 1, now())
      on conflict (scope, bucket)
      do update set count = public.web_search_quota_counters.count + 1, updated_at = now();
  end if;

  if coalesce(p_global_total_limit, 0) > 0 then
    insert into public.web_search_quota_counters (scope, bucket, count, updated_at)
      values ('global_total', 'pilot', 1, now())
      on conflict (scope, bucket)
      do update set count = public.web_search_quota_counters.count + 1, updated_at = now();
  end if;

  insert into public.web_search_attempts (project, request_id) values (p_project, p_request_id);

  return jsonb_build_object('allowed', true, 'reason', 'ok');
end;
$$;

-- Однократная запись исхода попытки. Идемпотентна: повторный вызов не меняет уже закрытую запись.
create or replace function public.web_search_record_result(
  p_project text,
  p_request_id text,
  p_status text,
  p_latency_ms integer,
  p_sources_count integer,
  p_provider_called boolean,
  p_cost_rub numeric,
  p_tariff_bucket text
)
returns jsonb language plpgsql set search_path = pg_catalog, public as $$
begin
  update public.web_search_attempts
     set status = p_status,
         latency_ms = case when p_latency_ms is null then null else greatest(0, p_latency_ms) end,
         sources_count = greatest(0, coalesce(p_sources_count, 0)),
         provider_called = coalesce(p_provider_called, false),
         cost_rub = greatest(0, coalesce(p_cost_rub, 0)),
         tariff_bucket = p_tariff_bucket,
         finished_at = now()
   where project = p_project
     and request_id = p_request_id
     and finished_at is null;

  return jsonb_build_object('ok', true);
end;
$$;

-- Агрегаты только по проектам: число попыток, статусы, p95 успешно завершённого поиска (без тайм-аутов) и сумма RUB.
-- Никаких запросов, URL, фрагментов или идентификаторов пользователей в выдаче нет.
create or replace function public.web_search_project_stats(p_project text default null)
returns table(
  project text,
  attempts bigint,
  provider_calls bigint,
  unfinished_count bigint,
  ok_count bigint,
  empty_count bigint,
  timeout_count bigint,
  rate_limited_count bigint,
  unavailable_count bigint,
  blocked_count bigint,
  avg_latency_ms numeric,
  p95_latency_ms numeric,
  cost_rub numeric
)
language sql stable set search_path = pg_catalog, public as $$
  select
    a.project,
    count(*)::bigint as attempts,
    count(*) filter (where a.provider_called)::bigint as provider_calls,
    count(*) filter (where a.status is null)::bigint as unfinished_count,
    count(*) filter (where a.status = 'ok')::bigint as ok_count,
    count(*) filter (where a.status = 'empty')::bigint as empty_count,
    count(*) filter (where a.status = 'timeout')::bigint as timeout_count,
    count(*) filter (where a.status = 'rate_limited')::bigint as rate_limited_count,
    count(*) filter (where a.status = 'unavailable')::bigint as unavailable_count,
    count(*) filter (where a.status = 'blocked')::bigint as blocked_count,
    round(avg(a.latency_ms) filter (where a.provider_called and a.latency_ms is not null)::numeric, 1) as avg_latency_ms,
    round((percentile_cont(0.95) within group (order by a.latency_ms)
      filter (where a.provider_called and coalesce(a.status, '') <> 'timeout' and a.latency_ms is not null))::numeric, 1) as p95_latency_ms,
    round(coalesce(sum(a.cost_rub), 0)::numeric, 4) as cost_rub
  from public.web_search_attempts a
  where p_project is null or a.project = p_project
  group by a.project
  order by a.project;
$$;

revoke all on function public.web_search_consume_quota(text, text, text, integer, integer, integer, text, text)
  from public, anon, authenticated;
grant execute on function public.web_search_consume_quota(text, text, text, integer, integer, integer, text, text)
  to service_role;

revoke all on function public.web_search_record_result(text, text, text, integer, integer, boolean, numeric, text)
  from public, anon, authenticated;
grant execute on function public.web_search_record_result(text, text, text, integer, integer, boolean, numeric, text)
  to service_role;

revoke all on function public.web_search_project_stats(text)
  from public, anon, authenticated;
grant execute on function public.web_search_project_stats(text)
  to service_role;

commit;

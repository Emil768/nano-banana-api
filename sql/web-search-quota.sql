begin;

-- Атомарные счётчики ПОПЫТОК поиска: раздельно по проектам и пользователям + общий предохранитель пилота.
-- Сырые запросы, фрагменты и user_id здесь не хранятся: пользователь — HMAC-хеш (subject_hash).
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

alter table public.web_search_quota_counters enable row level security;
alter table public.web_search_attempts enable row level security;
revoke all on public.web_search_quota_counters from public, anon, authenticated;
revoke all on public.web_search_attempts from public, anon, authenticated;
grant select, insert, update, delete on public.web_search_quota_counters to service_role;
grant select, insert, update, delete on public.web_search_attempts to service_role;

create or replace function public.web_search_consume_quota(
  p_project text,
  p_subject_hash text,
  p_request_id text,
  p_user_daily_limit integer,
  p_project_total_limit integer,
  p_global_total_limit integer
)
returns jsonb language plpgsql set search_path = pg_catalog, public as $$
declare
  v_day text := (now() at time zone 'Europe/Moscow')::date::text;
  v_user_bucket text;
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

  v_user_bucket := p_project || ':' || p_subject_hash || ':' || v_day;

  select coalesce(max(count), 0) into v_user_count
    from public.web_search_quota_counters
    where scope = 'user_day' and bucket = v_user_bucket;

  select coalesce(max(count), 0) into v_project_count
    from public.web_search_quota_counters
    where scope = 'project_total' and bucket = p_project;

  select coalesce(max(count), 0) into v_global_count
    from public.web_search_quota_counters
    where scope = 'global_total' and bucket = 'pilot';

  if v_user_count >= greatest(1, coalesce(p_user_daily_limit, 3)) then
    return jsonb_build_object('allowed', false, 'reason', 'quota_user_daily');
  end if;
  if v_project_count >= greatest(1, coalesce(p_project_total_limit, 100)) then
    return jsonb_build_object('allowed', false, 'reason', 'quota_project_total');
  end if;
  if v_global_count >= greatest(1, coalesce(p_global_total_limit, 100)) then
    return jsonb_build_object('allowed', false, 'reason', 'quota_total');
  end if;

  insert into public.web_search_quota_counters (scope, bucket, count, updated_at)
    values ('user_day', v_user_bucket, 1, now())
    on conflict (scope, bucket)
    do update set count = public.web_search_quota_counters.count + 1, updated_at = now();

  insert into public.web_search_quota_counters (scope, bucket, count, updated_at)
    values ('project_total', p_project, 1, now())
    on conflict (scope, bucket)
    do update set count = public.web_search_quota_counters.count + 1, updated_at = now();

  insert into public.web_search_quota_counters (scope, bucket, count, updated_at)
    values ('global_total', 'pilot', 1, now())
    on conflict (scope, bucket)
    do update set count = public.web_search_quota_counters.count + 1, updated_at = now();

  insert into public.web_search_attempts (project, request_id) values (p_project, p_request_id);

  return jsonb_build_object('allowed', true, 'reason', 'ok');
end;
$$;

revoke all on function public.web_search_consume_quota(text, text, text, integer, integer, integer)
  from public, anon, authenticated;
grant execute on function public.web_search_consume_quota(text, text, text, integer, integer, integer)
  to service_role;

commit;

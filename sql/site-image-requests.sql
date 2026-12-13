begin;

create table if not exists public.site_image_requests (
  request_id uuid primary key,
  user_id text not null,
  status text not null check (status in ('running', 'succeeded', 'failed')),
  cost integer not null check (cost > 0),
  lease_until timestamptz not null,
  http_status integer,
  result jsonb,
  result_until timestamptz
);

create index if not exists site_image_requests_running
  on public.site_image_requests (user_id, lease_until) where status = 'running';
create index if not exists site_image_requests_result_expiry
  on public.site_image_requests (result_until) where result is not null;

alter table public.site_image_requests enable row level security;
revoke all on public.site_image_requests from public, anon, authenticated;

create or replace function public.site_image_receipt(p_user text, p_request uuid)
returns jsonb language sql set search_path = pg_catalog, public as $$
  select case
    when status = 'running' and lease_until <= clock_timestamp() then
      jsonb_build_object('status', 'failed', 'http_status', 504, 'result',
        jsonb_build_object('code', 'GENERATION_INTERRUPTED', 'error',
          'Не удалось завершить генерацию. Баланс не списан.'))
    when status = 'running' then jsonb_build_object('status', 'running')
    when result_until <= now() then jsonb_build_object('status', 'expired')
    else jsonb_build_object('status', status, 'http_status', http_status, 'result', result)
  end
  from public.site_image_requests where request_id = p_request and user_id = p_user for share;
$$;

create or replace function public.site_image_begin(
  p_user text, p_request uuid, p_cost integer,
  p_users_table text, p_id_column text, p_balance_column text
)
returns jsonb language plpgsql set search_path = pg_catalog, public as $$
declare
  balance numeric;
  held bigint;
begin
  perform pg_advisory_xact_lock(hashtextextended('site-image:' || p_user, 0));
  if exists (select 1 from public.site_image_requests where request_id = p_request) then
    return coalesce(public.site_image_receipt(p_user, p_request), jsonb_build_object('status', 'not_found'));
  end if;

  execute format('select %I::numeric from public.%I where %I = %L for update',
    p_balance_column, p_users_table, p_id_column, p_user) into balance;
  balance := coalesce(balance, 0);
  select coalesce(sum(cost), 0) into held from public.site_image_requests
    where user_id = p_user and status = 'running' and lease_until > now();

  if balance - held < p_cost then
    -- Сохраняем отказ под тем же UUID, чтобы повтор POST после пополнения не стартовал сам.
    insert into public.site_image_requests
      (request_id, user_id, status, cost, lease_until, http_status, result, result_until)
    values (p_request, p_user, 'failed', p_cost, now(), 402, jsonb_build_object(
      'code', case when balance >= p_cost then 'BALANCE_RESERVED' else 'INSUFFICIENT_BALANCE' end,
      'error', case when balance >= p_cost then 'Генерации заняты текущими запросами. Дождитесь их завершения.'
        else 'Недостаточно генераций. Пополните баланс.' end,
      'balance', balance, 'required', p_cost), now() + interval '1 day')
    on conflict (request_id) do nothing;
    return coalesce(public.site_image_receipt(p_user, p_request), jsonb_build_object('status', 'not_found'));
  end if;

  insert into public.site_image_requests (request_id, user_id, status, cost, lease_until)
    values (p_request, p_user, 'running', p_cost, now() + interval '20 minutes')
    on conflict (request_id) do nothing;
  if not found then
    return coalesce(public.site_image_receipt(p_user, p_request), jsonb_build_object('status', 'not_found'));
  end if;
  return jsonb_build_object('status', 'started');
end;
$$;

create or replace function public.site_image_finish(
  p_user text, p_request uuid, p_status integer, p_result jsonb, p_charge integer,
  p_users_table text, p_id_column text, p_balance_column text
)
returns jsonb language plpgsql set search_path = pg_catalog, public as $$
declare
  job public.site_image_requests%rowtype;
  balance numeric;
begin
  perform pg_advisory_xact_lock(hashtextextended('site-image:' || p_user, 0));
  select * into job from public.site_image_requests
    where request_id = p_request and user_id = p_user for update;
  if not found then return jsonb_build_object('status', 'not_found'); end if;
  if job.status <> 'running' or job.lease_until <= clock_timestamp() then
    return public.site_image_receipt(p_user, p_request);
  end if;

  if p_status = 200 then
    if p_charge < 1 or p_charge > job.cost or jsonb_typeof(p_result->'images') is distinct from 'array'
       or jsonb_array_length(p_result->'images') <> p_charge then
      raise exception 'Invalid image receipt';
    end if;
    execute format('select %I::numeric from public.%I where %I = %L for update',
      p_balance_column, p_users_table, p_id_column, p_user) into balance;
    if job.lease_until <= clock_timestamp() then return public.site_image_receipt(p_user, p_request); end if;
    execute format('update public.%1$I set %2$I = %2$I - $1 where %3$I = %4$L and %2$I >= $1 returning %2$I::numeric',
      p_users_table, p_balance_column, p_id_column, p_user) using p_charge into balance;
    if balance is null then
      p_status := 402;
      p_result := jsonb_build_object('code', 'INSUFFICIENT_BALANCE', 'error',
        'Баланс изменился во время генерации. За этот запрос ничего не списано. Пополните баланс.');
    else
      p_result := p_result || jsonb_build_object('balance', balance);
    end if;
  end if;

  update public.site_image_requests set
    status = case when p_status = 200 then 'succeeded' else 'failed' end,
    http_status = p_status, result = p_result, result_until = now() + interval '1 day'
    where request_id = p_request;
  return public.site_image_receipt(p_user, p_request);
end;
$$;

-- Удаляем тяжёлые данные по истечении срока. UUID остаются для защиты от повторов.
create or replace function public.site_image_prune()
returns void language sql set search_path = pg_catalog, public as $$
  update public.site_image_requests set result = null
    where result is not null and result_until <= now();
  update public.site_image_requests set status = 'failed', http_status = 504, result_until = now() + interval '1 day',
    result = jsonb_build_object('code', 'GENERATION_INTERRUPTED', 'error',
      'Не удалось завершить генерацию. Баланс не списан.')
    where status = 'running' and lease_until <= now();
$$;

revoke all on function public.site_image_receipt(text, uuid),
  public.site_image_begin(text, uuid, integer, text, text, text),
  public.site_image_finish(text, uuid, integer, jsonb, integer, text, text, text),
  public.site_image_prune() from public, anon, authenticated;
grant execute on function public.site_image_receipt(text, uuid),
  public.site_image_begin(text, uuid, integer, text, text, text),
  public.site_image_finish(text, uuid, integer, jsonb, integer, text, text, text),
  public.site_image_prune() to service_role;
grant select, insert, update on public.site_image_requests to service_role;

commit;

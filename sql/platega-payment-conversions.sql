begin;

create table if not exists public.platega_payments (
  transaction_id uuid primary key,
  return_ref uuid unique,
  chat_id text not null,
  metrika_client_id text check (metrika_client_id ~ '^[0-9]{1,32}$'),
  yclid text check (yclid ~ '^[A-Za-z0-9_-]{1,128}$'),
  status text not null default 'pending' check (status in ('pending', 'canceled', 'credited')),
  paid_at timestamptz,
  paid_amount numeric check (paid_amount > 0),
  paid_currency text check (paid_currency ~ '^[A-Z]{3}$'),
  conversion_state text not null default 'pending'
    check (conversion_state in ('pending', 'sending', 'uncertain', 'sent', 'failed')),
  conversion_attempts integer not null default 0,
  conversion_next_at timestamptz not null default now(),
  conversion_lease uuid,
  conversion_error text,
  metrika_upload_id bigint
);

alter table public.platega_payments
  add column if not exists checkout_verified boolean not null default false,
  add column if not exists legacy_credit_approved boolean not null default false,
  add column if not exists legacy_review_evidence text,
  add column if not exists confirmed_plan_id text,
  add column if not exists confirmed_discount_percent integer;

alter table public.platega_payments enable row level security;
revoke all on public.platega_payments from public, anon, authenticated;
grant select, insert, update on public.platega_payments to service_role;

create index if not exists platega_payments_conversion_queue
  on public.platega_payments (conversion_next_at)
  where status = 'credited' and checkout_verified
    and conversion_state in ('pending', 'sending', 'uncertain')
    and (metrika_client_id is not null or yclid is not null)
    and paid_amount is not null and paid_currency is not null;

-- Подтверждение сохраняется прежде, чем обработчик обращается к тарифу или балансу.
-- Старый формат payload сам по себе не доказывает, что начисления ещё не было.
create or replace function public.record_platega_confirmation(
  p_transaction_id uuid,
  p_chat_id text,
  p_checkout_ref uuid,
  p_plan_id text,
  p_discount_percent integer,
  p_paid_at timestamptz,
  p_paid_amount numeric,
  p_paid_currency text
)
returns text
language plpgsql
set search_path = pg_catalog, public
as $$
declare
  payment public.platega_payments%rowtype;
begin
  insert into public.platega_payments (transaction_id, chat_id)
  values (p_transaction_id, p_chat_id)
  on conflict (transaction_id) do nothing;

  select * into strict payment from public.platega_payments
    where transaction_id = p_transaction_id for update;
  if payment.chat_id <> p_chat_id then
    raise exception 'Platega transaction belongs to a different account';
  end if;
  if payment.status = 'credited' then
    return 'already_credited';
  end if;
  if (p_checkout_ref is not null and payment.return_ref is not null and payment.return_ref <> p_checkout_ref)
    or (payment.checkout_verified and p_checkout_ref is null)
    or (payment.confirmed_plan_id is not null and
      (payment.confirmed_plan_id <> p_plan_id or payment.confirmed_discount_percent <> p_discount_percent)) then
    raise exception 'Platega confirmation does not match the saved payment';
  end if;

  update public.platega_payments
    set status = 'pending',
        return_ref = coalesce(return_ref, p_checkout_ref),
        checkout_verified = not legacy_credit_approved and (checkout_verified or p_checkout_ref is not null),
        confirmed_plan_id = p_plan_id,
        confirmed_discount_percent = p_discount_percent,
        paid_at = coalesce(paid_at, p_paid_at),
        paid_amount = coalesce(paid_amount, p_paid_amount),
        paid_currency = coalesce(paid_currency, p_paid_currency)
    where transaction_id = p_transaction_id
    returning * into payment;

  if payment.checkout_verified or payment.legacy_credit_approved then
    return 'ready';
  end if;
  return 'needs_review';
end;
$$;

-- Начисление и запись подтверждения коммитятся вместе. Метрика в этой транзакции не вызывается.
-- p_before и p_after содержат те же поля пользователя, которые обновлял прежний обработчик.
create or replace function public.credit_platega_payment(
  p_transaction_id uuid,
  p_chat_id text,
  p_users_table text,
  p_chat_column text,
  p_before jsonb,
  p_after jsonb,
  p_paid_at timestamptz,
  p_paid_amount numeric,
  p_paid_currency text
)
returns text
language plpgsql
set search_path = pg_catalog, public
as $$
declare
  payment public.platega_payments%rowtype;
  account jsonb;
  expected jsonb;
  assignments text;
  affected integer;
begin
  select * into payment from public.platega_payments
    where transaction_id = p_transaction_id for update;
  if not found then
    return 'needs_review';
  end if;
  if payment.chat_id <> p_chat_id then
    raise exception 'Platega transaction belongs to a different account';
  end if;
  if payment.status = 'credited' then
    return 'already_credited';
  end if;
  if payment.confirmed_plan_id is null or not (payment.checkout_verified or payment.legacy_credit_approved) then
    return 'needs_review';
  end if;

  execute format('select to_jsonb(u) from public.%I u where u.%I = %L for update',
    p_users_table, p_chat_column, p_chat_id)
    into account;
  if account is null then
    raise exception 'Platega account no longer exists';
  end if;
  execute format('select to_jsonb(snapshot) from jsonb_populate_record(null::public.%I, $1) snapshot',
    p_users_table)
    into expected using p_before;
  if exists (
    select 1 from jsonb_object_keys(p_before) as keys(field)
    where account -> field is distinct from expected -> field
  ) then
    raise exception 'Platega account changed during credit' using errcode = '40001';
  end if;

  select string_agg(format('%1$I = patch.%1$I', field), ', ')
    into assignments from jsonb_object_keys(p_after) as keys(field);
  execute format(
    'update public.%1$I u set %2$s
       from jsonb_populate_record(null::public.%1$I, $1) patch
      where u.%3$I = %4$L',
    p_users_table, assignments, p_chat_column, p_chat_id
  ) using p_after;
  get diagnostics affected = row_count;
  if affected <> 1 then
    raise exception 'Platega credit must update exactly one account';
  end if;

  update public.platega_payments
    set status = 'credited', paid_at = coalesce(paid_at, p_paid_at),
        paid_amount = coalesce(paid_amount, p_paid_amount),
        paid_currency = coalesce(paid_currency, p_paid_currency), conversion_next_at = now()
    where transaction_id = p_transaction_id;

  return 'credited';
end;
$$;

-- Блокировка строки работает и когда бэкенд запущен в нескольких экземплярах.
-- Просроченная аренда означает сверку с Метрикой, а не повторный POST.
create or replace function public.claim_platega_conversion()
returns table (
  transaction_id uuid,
  metrika_client_id text,
  yclid text,
  paid_at timestamptz,
  paid_amount numeric,
  paid_currency text,
  conversion_attempts integer,
  conversion_lease uuid,
  reconcile boolean
)
language sql
set search_path = pg_catalog, public
as $$
  with candidate as (
    select p.transaction_id, p.conversion_state in ('sending', 'uncertain') as reconcile
    from public.platega_payments p
    where p.status = 'credited' and p.checkout_verified
      and p.conversion_state in ('pending', 'sending', 'uncertain')
      and p.conversion_next_at <= now()
      and (p.metrika_client_id is not null or p.yclid is not null)
      and p.paid_amount is not null and p.paid_currency is not null
    order by p.conversion_next_at
    limit 1 for update skip locked
  )
  update public.platega_payments p
  set conversion_state = 'sending',
      conversion_attempts = p.conversion_attempts + 1,
      conversion_lease = gen_random_uuid(),
      conversion_next_at = now() + interval '2 minutes'
  from candidate
  where p.transaction_id = candidate.transaction_id
  returning p.transaction_id, p.metrika_client_id, p.yclid, p.paid_at,
    p.paid_amount, p.paid_currency, p.conversion_attempts, p.conversion_lease, candidate.reconcile;
$$;

revoke all on function public.record_platega_confirmation(uuid, text, uuid, text, integer, timestamptz, numeric, text) from public, anon, authenticated;
revoke all on function public.credit_platega_payment(uuid, text, text, text, jsonb, jsonb, timestamptz, numeric, text) from public, anon, authenticated;
revoke all on function public.claim_platega_conversion() from public, anon, authenticated;
grant execute on function public.record_platega_confirmation(uuid, text, uuid, text, integer, timestamptz, numeric, text) to service_role;
grant execute on function public.credit_platega_payment(uuid, text, text, text, jsonb, jsonb, timestamptz, numeric, text) to service_role;
grant execute on function public.claim_platega_conversion() to service_role;

commit;

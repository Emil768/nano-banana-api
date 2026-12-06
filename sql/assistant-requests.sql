begin;

-- Общая схема сайта и Telegram. У старых чатов нет сохранённой метки канала.
alter table public.assistant_conversations
  add column if not exists source text not null default 'web';

create table if not exists public.assistant_requests (
  user_id text not null,
  request_id uuid not null,
  attempt_id uuid not null,
  lease_until timestamptz not null,
  result jsonb,
  primary key (user_id, request_id)
);

alter table public.assistant_requests add column if not exists cancelled_at timestamptz;
alter table public.assistant_requests enable row level security;
revoke all on public.assistant_requests from public, anon, authenticated;
grant select, insert, update, delete on public.assistant_requests to service_role;

create or replace function public.assistant_begin_request(p_user text, p_request uuid, p_attempt uuid)
returns jsonb language plpgsql set search_path = pg_catalog, public as $$
declare
  previous jsonb;
begin
  perform pg_advisory_xact_lock(hashtextextended('assistant:' || p_user, 0));
  select result into previous from public.assistant_requests
    where user_id = p_user and request_id = p_request;
  if previous is not null then
    return jsonb_build_object('replayed', true, 'result', previous);
  end if;
  if exists (
    select 1 from public.assistant_requests
    where user_id = p_user and result is null and lease_until > now()
  ) then
    return jsonb_build_object('busy', true);
  end if;
  delete from public.assistant_requests where user_id = p_user and result is null;
  insert into public.assistant_requests (user_id, request_id, attempt_id, lease_until)
    values (p_user, p_request, p_attempt, now() + interval '30 minutes');
  return jsonb_build_object('started', true);
end;
$$;

create or replace function public.assistant_finish_request(
  p_user text, p_request uuid, p_attempt uuid,
  p_users_table text, p_id_column text, p_balance_column text,
  p_expected jsonb, p_usage jsonb, p_image_cost integer,
  p_conversation bigint, p_title text, p_source text, p_messages jsonb
)
returns jsonb language plpgsql set search_path = pg_catalog, public as $$
declare
  request_row public.assistant_requests%rowtype;
  account jsonb;
  message_row public.assistant_messages%rowtype;
  message_item jsonb;
  saved_ids jsonb := '{}'::jsonb;
  assignments text;
  balance numeric;
  response jsonb;
  receipt jsonb := '{}'::jsonb;
  created boolean := p_conversation is null;
begin
  perform pg_advisory_xact_lock(hashtextextended('assistant:' || p_user, 0));
  select * into request_row from public.assistant_requests
    where user_id = p_user and request_id = p_request for update;
  if not found or request_row.attempt_id <> p_attempt then
    return jsonb_build_object('error', 'EXPIRED');
  end if;
  if request_row.result is not null then
    return request_row.result;
  end if;
  if request_row.cancelled_at is not null then
    return jsonb_build_object('error', 'CANCELLED');
  end if;
  if request_row.lease_until <= now() then
    return jsonb_build_object('error', 'EXPIRED');
  end if;

  execute format('select to_jsonb(u) from public.%I u where u.%I = %L for update',
    p_users_table, p_id_column, p_user) into account;
  if account is null or exists (
    select 1 from jsonb_each(p_expected) e
      where coalesce(account -> e.key, 'null'::jsonb) is distinct from e.value
  ) then
    return jsonb_build_object('error', 'ACCOUNT_CHANGED');
  end if;
  balance := coalesce((account ->> p_balance_column)::numeric, 0);
  if p_image_cost < 0 or (p_image_cost > 0 and balance < p_image_cost) then
    return jsonb_build_object('error', 'INSUFFICIENT_BALANCE');
  end if;
  if p_image_cost > 0 then
    balance := balance - p_image_cost;
    p_usage := p_usage || jsonb_build_object(p_balance_column, balance);
  end if;
  if p_usage <> '{}'::jsonb then
    select string_agg(format('%1$I = patch.%1$I', key), ', ')
      into assignments from jsonb_object_keys(p_usage) as keys(key);
    execute format('update public.%1$I u set %2$s from jsonb_populate_record(null::public.%1$I, $1) patch where u.%3$I = %4$L',
      p_users_table, assignments, p_id_column, p_user) using p_usage;
  end if;

  if p_conversation is null then
    insert into public.assistant_conversations (user_id, title, source)
      values (p_user, p_title, coalesce(p_source, 'web')) returning id into p_conversation;
  else
    update public.assistant_conversations set updated_at = clock_timestamp()
      where id = p_conversation and user_id::text = p_user returning title into p_title;
    if not found then
      raise exception 'Assistant conversation no longer available';
    end if;
  end if;
  for message_item in select value from jsonb_array_elements(p_messages) loop
    if message_item ->> 'role' = 'assistant' then
      receipt := receipt || jsonb_build_object('text_saved', coalesce(message_item ->> 'content', '') <> '',
        'model', message_item ->> 'result_model', 'elapsed_ms', message_item -> 'elapsed_ms');
    elsif message_item ->> 'role' = 'tool' then
      receipt := receipt || jsonb_build_object('image_model', message_item ->> 'result_model');
    end if;
    message_row := jsonb_populate_record(null::public.assistant_messages, message_item);
    insert into public.assistant_messages
      (conversation_id, role, content, image_url, tool_name, files, files_text,
       tokens_in, tokens_out, units, cost_usd, last_viewed_at)
      values (p_conversation, message_row.role, coalesce(message_row.content, ''),
        message_row.image_url, message_row.tool_name, message_row.files, message_row.files_text,
        coalesce(message_row.tokens_in, 0), coalesce(message_row.tokens_out, 0),
        coalesce(message_row.units, 0), coalesce(message_row.cost_usd, 0), message_row.last_viewed_at)
      returning id into message_row.id;
    saved_ids := saved_ids || jsonb_build_object(message_row.role, message_row.id);
  end loop;

  response := jsonb_build_object('conversation_id', p_conversation, 'title', p_title,
    'balance', balance, 'ids', saved_ids, 'created', created) || receipt;
  update public.assistant_requests set result = response
    where user_id = p_user and request_id = p_request;
  return response;
end;
$$;

create or replace function public.assistant_cancel_request(p_user text, p_request uuid)
returns void language sql set search_path = pg_catalog, public as $$
  update public.assistant_requests set cancelled_at = clock_timestamp()
    where user_id = p_user and request_id = p_request and result is null
$$;

revoke all on function public.assistant_cancel_request(text, uuid) from public, anon, authenticated;
grant execute on function public.assistant_cancel_request(text, uuid) to service_role;
create or replace function public.assistant_search_conversations(
  p_user text, p_query text, p_before timestamptz, p_before_id bigint
) returns table(id bigint, title text, updated_at timestamptz)
language sql stable set search_path = pg_catalog, public as $$
  select c.id, c.title, c.updated_at from public.assistant_conversations c
  where c.user_id = p_user
    and (p_before is null or (c.updated_at, c.id) < (p_before, p_before_id))
    and (p_query = '' or position(lower(p_query) in lower(c.title)) > 0
      or exists (select 1 from public.assistant_messages m where m.conversation_id = c.id
        and m.role in ('user', 'assistant') and position(lower(p_query) in lower(m.content)) > 0))
  order by c.updated_at desc, c.id desc
  limit 31
$$;

revoke all on function public.assistant_search_conversations(text, text, timestamptz, bigint) from public, anon, authenticated;
grant execute on function public.assistant_search_conversations(text, text, timestamptz, bigint) to service_role;
revoke all on function public.assistant_begin_request(text, uuid, uuid) from public, anon, authenticated;
revoke all on function public.assistant_finish_request(text, uuid, uuid, text, text, text, jsonb, jsonb, integer, bigint, text, text, jsonb) from public, anon, authenticated;
grant execute on function public.assistant_begin_request(text, uuid, uuid) to service_role;
grant execute on function public.assistant_finish_request(text, uuid, uuid, text, text, text, jsonb, jsonb, integer, bigint, text, text, jsonb) to service_role;

commit;

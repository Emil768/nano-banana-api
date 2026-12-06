-- Ручная сверка. Этот сценарий не начисляет генерации и не отправляет аналитику.
begin;

create temporary table verified_platega_history (
  transaction_id uuid primary key,
  chat_id text not null check (btrim(chat_id) <> ''),
  finding text not null check (finding in ('already_credited', 'confirmed_not_credited')),
  evidence text not null check (btrim(evidence) <> '')
) on commit drop;

-- Вставь сюда только проверенные ID и владельцев, по одному платежу на строку.
-- Для evidence укажи ссылку или номер записи, подтверждающей результат сверки.
-- INSERT INTO verified_platega_history (transaction_id, chat_id, finding, evidence)
-- VALUES ('<transactionId>', '<chat_id>', 'already_credited', '<ref>');

do $$
declare
  reviewed integer;
begin
  insert into public.platega_payments as current_payment (
    transaction_id, chat_id, status, legacy_credit_approved, legacy_review_evidence
  )
  select transaction_id, chat_id,
    case when finding = 'already_credited' then 'credited' else 'pending' end,
    finding = 'confirmed_not_credited', evidence
  from verified_platega_history
  on conflict (transaction_id) do update
    set status = case when excluded.status = 'credited' then 'credited' else current_payment.status end,
        legacy_credit_approved = excluded.legacy_credit_approved and current_payment.status <> 'credited',
        legacy_review_evidence = excluded.legacy_review_evidence
    where not current_payment.checkout_verified
      and current_payment.chat_id = excluded.chat_id
      and (current_payment.status <> 'credited' or excluded.status = 'credited');

  get diagnostics reviewed = row_count;
  if reviewed <> (select count(*) from verified_platega_history) then
    raise exception 'Сверка отменена: есть новый платёж, другой владелец или попытка повторно одобрить проведённое начисление';
  end if;
end;
$$;

commit;

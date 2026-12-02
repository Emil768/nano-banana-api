-- ИИ-ассистент в Telegram-боте (режим «Чат GPT»).
-- Диалоги бота отмечаются source = 'telegram': бот всегда пишет в последний такой диалог,
-- кнопка «Чат GPT» начинает новый. Telegram историю боту не отдаёт — храним у себя.
-- Только добавляет колонку и индекс, повторный запуск безопасен.

alter table assistant_conversations
  add column if not exists source text not null default 'web';

create index if not exists assistant_conversations_user_source_idx
  on assistant_conversations (user_id, source, updated_at desc);

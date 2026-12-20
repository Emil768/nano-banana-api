# Nano Banana Backend

Готовый backend для:
- входа через Telegram Widget (`/auth/telegram/callback`);
- идентификации пользователя по `chat_id` в Supabase;
- проксирования генерации (`/api/generate-image`) с скрытым API-ключом.
- оплаты и пополнения генераций через webhook (`/api/webhooks/platega`).

## 1) Что нужно от тебя

1. Хостинг с Node.js (18+).
2. Домен API (пример: `https://api.nanobananaa.ru`).
3. Данные:
   - `TELEGRAM_BOT_TOKEN`
   - `FEEDBACK_CHAT_ID` — chat id хелпера/группы для отзывов с `/feedback`
   - `SUPABASE_URL`
   - `SUPABASE_SERVICE_ROLE_KEY`
   - `LAOZHANG_API_KEY`
4. Таблица Supabase, где есть `chat_id` (или свое имя колонки).

## 2) Быстрый запуск

```bash
cd backend
npm install
cp .env.example .env
npm start
```

## 3) Важные .env поля

- `FRONTEND_ORIGIN=https://nanobananaa.ru`
- `FRONTEND_SUCCESS_REDIRECT=https://nanobananaa.ru`
- `FRONTEND_ERROR_REDIRECT=https://nanobananaa.ru?auth_error=1`
- `COOKIE_DOMAIN=.nanobananaa.ru`
- `COOKIE_SECURE=true`
- `SUPABASE_USERS_TABLE=users`
- `SUPABASE_CHAT_ID_COLUMN=chat_id`
- `SUPABASE_BALANCE_COLUMN=balance`
- `SUPABASE_TOTAL_SUM_COLUMN=total_sum`
- `SUPABASE_PRICES_TABLE=user_price`
- `SUPABASE_PRICE_ID_COLUMN=id`
- `SUPABASE_PRICE_NAME_COLUMN=name`
- `SUPABASE_PRICE_GENERATIONS_COLUMN=generations`
- `SUPABASE_PRICE_AMOUNT_COLUMN=price_rub`
- `SUPABASE_VERSION_COLUMN=version` — колонка общая с ботом; сайт только ставит `PRO` новым юзерам
- `SUPABASE_PROMO_TABLE=promo_codes` — таблица промокодов (схема: `sql/promo_codes.sql`)
- `LAOZHANG_AUTH_MODE=bearer` (или `query`)
- `LAOZHANG_URL=https://api.laozhang.ai/v1/images/generations` — полный URL шага 1 (GPT Images); хост из того же значения используется для относительного `LAOZHANG_GEMINI_MODEL`.
- `GPT_MODEL=gpt-image-2.5-flare-vip` — модель для шага 1 (Images API)
- `LAOZHANG_GEMINI_MODEL=/v1beta/models/gemini-nano-banana-2.1:generateContent` — запасной шаг (Gemini): путь на том же хосте или полный URL. `gemini-3.1-flash-image(-preview)` Google отключает 29.10.2026 — не возвращать

Порядок для `POST /api/generate-image`: каскад (1) flare-модель из `GPT_MODEL`, (2) обычная `gpt-image-2` из `GPT_FALLBACK_MODEL` (пусто — шаг выключен), (3) Gemini (`LAOZHANG_GEMINI_MODEL`). В ответе могут быть `fallbackTier`, `cascadeTotal`, `reconnectNotices`. При `"transparentBackground": true` к запросу GPT Images добавляются `background: "transparent"` и `output_format: "png"`, а шаги 2 и 3 не подключаются: прозрачный фон умеет только flare. Если она не справилась — **422** `TRANSPARENT_UNAVAILABLE` (или `TRANSPARENT_SAFETY`, если отказала модерация), генерация не списывается. Флаг `"gptOnly": true` (шлёт страница «Убрать фон») увеличивает таймаут ожидания модели до 5 минут.

- `VISION_MODEL=gemini-3-flash-preview` — «Промт по фото» (`POST /api/describe-image`): модель, которая описывает картинку
- `VISION_MODEL_FALLBACK=gpt-4.1-mini` — запасная, если основная не ответила
- `VISION_GEMINI_NATIVE=false` — `true`: Gemini зовётся нативным API (inline_data), а не через chat/completions
- `DESCRIBE_PER_MINUTE=10` — защита от скриптов: не больше N описаний в минуту на юзера (дневного лимита нет)

- `LAOZHANG_WAN_API_KEY=` — токен группы "Wan" в laozhang (обычный ключ не подойдёт)
- `LAOZHANG_BASE_URL=https://api.laozhang.ai` — запасной `https://api2.laozhang.ai`

`POST /api/generate-video/start` создаёт задачу `wan2.7-i2v` (720P, фото → `first_frame`) через `POST {LAOZHANG_BASE_URL}/wan/api/v1/services/aigc/video-generation/video-synthesis` с заголовком `X-DashScope-Async: enable`. `GET /api/generate-video/status` опрашивает `GET {LAOZHANG_BASE_URL}/v1/tasks/{task_id}`: `submitted`/`in_progress` — ждём, `completed` — видео в `result_url` (ссылка живёт 24 ч), всё остальное — провал. См. https://docs.laozhang.ai/en/api-capabilities/wan-video-generation

- `SUPABASE_SOURCE_COLUMN=` (опционально: если есть отдельная колонка для источника)
- `PAYMENT_PROVIDER_URL=https://app.platega.io/transaction/process`
- `PAYMENT_PROVIDER_API_KEY=...`
- `PAYMENT_PROVIDER_AUTH_MODE=none` (`none`/`bearer`/`header`)
- `PAYMENT_PROVIDER_KEY_HEADER=x-api-key`
- `PAYMENT_PROVIDER_MERCHANT_ID=...` (для Platega)
- `PAYMENT_PROVIDER_SECRET=...` (для Platega)
- `PAYMENT_PROVIDER_MERCHANT_HEADER=X-MerchantId`
- `PAYMENT_PROVIDER_SECRET_HEADER=X-Secret`
- `PAYMENT_METHOD=2`
- `PAYMENT_RETURN_URL=https://nanobananaa.ru`
- `PAYMENT_CURRENCY=RUB`
- `PAYMENT_WEBHOOK_SECRET=...` (рекомендуется)
- `PAYMENT_WEBHOOK_SECRET_HEADER=x-webhook-secret`

## 4) Что указывать в Telegram Widget

В `index.html`:

```html
<script async src="https://telegram.org/js/telegram-widget.js?22"
  data-telegram-login="nano_bananaa_ai_bot"
  data-size="large"
  data-auth-url="https://api.nanobananaa.ru/auth/telegram/callback"
  data-request-access="write">
</script>
```

В BotFather `/setdomain`:

`nanobananaa.ru`  
или если виджет стоит на поддомене:
`www.nanobananaa.ru`

## 5) Что делает callback

`GET /auth/telegram/callback`:
- валидирует `hash` Telegram;
- проверяет свежесть `auth_date`;
- берет `id` как `chat_id`;
- ищет пользователя в Supabase по `chat_id`;
- при `AUTO_CREATE_USER=true` создаст запись, если ее нет (минимум только `chat_id`);
- ставит cookie `chatid` и `tg_session`;
- редиректит на `FRONTEND_SUCCESS_REDIRECT`.

## 6) API фронту

- `GET /health`
- `GET /auth/me` (нужна cookie)
- `POST /auth/logout`
- `GET /api/pricing` (нужна cookie)
- `POST /api/payments/create` принимает `planId`, необязательный `promoCode` и необязательный `attribution: { clientId, yclid }`. Авторизация по сессии обязательна.
- `GET /api/payments/status/:reference` возвращает `pending`, `credited` или `canceled` только владельцу платежа. Для чужого или неизвестного платежа возвращается `404`.
- `POST /api/webhooks/platega` (webhook от платежки)
- `POST /api/generate-image` (нужна cookie)

## 7) Проверка после деплоя

1. Открыть `https://nanobananaa.ru/`
2. Нажать "Сгенерировать" -> открыть Telegram Login
3. После входа должен быть редирект обратно на страницу
4. Проверить `GET https://api.nanobananaa.ru/auth/me` (должен вернуть `authenticated: true`)
5. Запустить генерацию

## 8) Важно по безопасности

- Не хранить `SUPABASE_SERVICE_ROLE_KEY`, `LAOZHANG_API_KEY` и `LAOZHANG_WAN_API_KEY` во фронте.
- Использовать только HTTPS.
- В проде лучше оставить `COOKIE_SECURE=true`.

## Подтверждённые покупки в Яндекс Метрике

### Переход со старого обработчика

Старый бэкенд хранит баланс и общую сумму покупок в записи пользователя. Реестра по `transactionId` у него нет. Выгрузка Platega показывает статус оплаты. Для сверки начисления нужно отдельное подтверждение со стороны сайта, например связанный с конкретным ID журнал доставки и запись об успешном начислении. [Выгрузка транзакций Platega](https://docs.platega.com/выгрузка-транзакций-в-json-37991987e0)

1. Проверь, что развёрнут старый обработчик, который обновляет баланс напрямую. Выполни актуальную [миграцию](sql/platega-payment-conversions.sql) в Supabase. Она не меняет пользователей и может быть установлена до переключения этого обработчика. Если развёрнут промежуточный вариант, который уже вызывает `credit_platega_payment` без регистрации подтверждения, отдельно согласуй переключение этой версии.
2. Пока старый бэкенд работает, сверь исторические `transactionId`. Заведи доказанно начисленные платежи по [шаблону ручной сверки](sql/platega-legacy-reconciliation.sql) со значением `already_credited`. Остальные не отмечай как начисленные по одной только выгрузке Platega.
3. Проверь заголовки доставки `X-MerchantId` и `X-Secret` или существующий `PAYMENT_WEBHOOK_SECRET` прокси. Учти все сервисы, которые создают транзакции для этого вебхука. Новый формат `nb2:<uuid>:` распознаёт только новый обработчик.
4. На переключении приостанови создание платежей. Дай старому обработчику закончить принятые запросы, затем переведи `/api/webhooks/platega` целиком на новый. На короткое время между версиями вебхуки должны получать ошибку, чтобы Platega повторила доставку. Только после проверки нового обработчика возобнови создание платежей на нём. Не используй параллельную обработку вебхуков старой и новой версиями. После выпуска ссылок `nb2` не возвращай старую версию на вебхук.
5. Проверь оплаченные транзакции переходного периода и доставки, для которых закончились попытки повтора в Platega. Неизвестный старый `CONFIRMED` сохраняется для сверки и получает `needs_review`. Если старый обработчик уже отключён и подтверждено, что начисления не было, проверь соответствие текущего тарифа исходной покупке. Для совпадающего тарифа используй `confirmed_not_credited` в шаблоне и вручную повтори `CONFIRMED` из кабинета Platega. Покупки изменённых или удалённых пакетов разбери отдельно по исходным условиям. Воркер Метрики старые платежи пропустит. [Правила повторной доставки Platega](https://docs.platega.com/колбэки-общая-информация-2499110m0)

Запрос ниже показывает очередь старых подтверждений для сверки.

```sql
select transaction_id, chat_id, confirmed_plan_id, paid_at, legacy_credit_approved
from public.platega_payments
where not checkout_verified and status = 'pending' and paid_at is not null
order by paid_at;
```

Для отправки аналитики создай в счётчике `106429810` цель «Целевое событие» с условием «совпадает» и ID `billing_pay_success`. Задай только на бэкенде `METRIKA_OFFLINE_TOKEN` с доступом к загрузке офлайн-данных и чтению списка загрузок. Без токена новые события остаются в очереди. Если нужно отключить аналитику, убери токен и оставь новый обработчик платежей.

`PAYMENT_RETURN_URL` задаёт адрес возврата после оплаты. Необязательный `PAYMENT_FAILED_RETURN_URL` по умолчанию использует тот же адрес. Страница на разрешённом домене получает только ссылочный ID платежа. Начисление и отправка цели зависят от подтверждённого вебхука, поэтому работают и без возврата пользователя.

Состояние отправки хранится в `platega_payments`. `sent` означает, что Метрика приняла загрузку. Статус привязки к визиту можно проверить в Метрике по `metrika_upload_id`. При потере ответа очередь сверяет список загрузок по комментарию `Platega` + ID транзакции без дефисов. Если загрузку не удаётся найти, проверь этот комментарий в Метрике перед ручной повторной отправкой.

## ИИ-ассистент (`/assistant`)

Код — `src/assistant.js`, системный промт — `prompts/assistant-system.md` (читается на каждом запросе, правится без рестарта).

Один раз прогнать в Supabase → SQL Editor:
1. `sql/assistant.sql` — колонки в `user_settings`, таблицы диалогов, бакет `assistant-images`.
2. `sql/assistant-private-images.sql` — приватные картинки (path вместо ссылки), удаление по сроку.
3. `sql/assistant-window.sql` — хранение окна лимита и статистики открытий.
4. `sql/assistant-files.sql` — документы и файлы с кодом.
5. `sql/tariffs-2026-10.sql` — новые цены и уровни ассистента в `user_price` (в момент запуска тарифов).

Статистика за день — `sql/assistant-stats.sql`.

Роуты (все с cookie): `GET /api/assistant/state`, `GET /api/assistant/conversations`, `GET /api/assistant/conversations/:id/messages`, `POST /api/assistant/upload`, `POST /api/assistant/chat` (ответ — SSE: `meta`, `delta`, `tool_start`, `image`, `tool_error`, `error`, `done`).

Учёт: `units = tokens_in + tokens_out × ASSISTANT_OUT_WEIGHT`. Юзер видит только процент.
Уровень даёт пакет: колонка `user_price.assistant_tier` (`pro`/`mega`/`ultra`), при оплате ставится на `ASSISTANT_TIER_DAYS` дней, не понижается.

Env (в скобках — значение по умолчанию):
- `ASSISTANT_MODEL` (`gpt-6-luna`), `ASSISTANT_MODEL_LABEL` (`GPT-6 Luna`), `ASSISTANT_API_URL` (`https://api.laozhang.ai/v1/chat/completions`), ключ — общий `LAOZHANG_API_KEY`
- `ASSISTANT_PRICE_IN` (0.10), `ASSISTANT_PRICE_OUT` (0.50) — $ за 1M токенов
- `ASSISTANT_MAX_TOKENS` (2500), `ASSISTANT_HISTORY_MESSAGES` (15), `ASSISTANT_OUT_WEIGHT` (5)
- `ASSISTANT_TRIAL_UNITS` (100000) — пробный, навсегда
- Окно лимита открывается первым запросом. Длительность задают `ASSISTANT_WINDOW_HOURS_PRO` / `_MEGA` / `_ULTRA` (3 / 2 / 1 час). Лимит за окно задают `ASSISTANT_WINDOW_UNITS_PRO` / `_MEGA` / `_ULTRA` (75000 / 150000 / 300000 единиц). Срок тарифа — `ASSISTANT_TIER_DAYS` (30 дней).
- `ASSISTANT_ENFORCE_LIMIT` (`true`) — `false` отключает блокировку по лимитам уровня
- Защита, работает всегда: `ASSISTANT_HARD_CAP_UNITS` (3000000 на юзера за сутки МСК, сумма всех окон), `ASSISTANT_DAILY_BUDGET_USD` (1 на всех), `ASSISTANT_MIN_INTERVAL_MS` (2000), `ASSISTANT_MAX_MESSAGE_CHARS` (2000)
- `ASSISTANT_IMAGES_BUCKET` (`assistant-images`, приватный: наружу только подписанные ссылки на час), `ASSISTANT_IMAGE_TTL_DAYS` (5 — потом файлы удаляются, текст остаётся)
- Документы и код: `ASSISTANT_FILES_BUCKET` (`assistant-files`, приватный), `ASSISTANT_DOC_MAX_CHARS` (20000 символов текста из файла). PDF, DOCX, XLSX, CSV, TXT/MD и файлы с кодом, до 10 МБ, до 3 на сообщение
- `ASSISTANT_VISION` (`true`) — модель видит прикреплённые фото (превью 1024px); `false` — только пути текстом

Для теста удобно: `ASSISTANT_TRIAL_UNITS=20000`, `ASSISTANT_WINDOW_HOURS_PRO=0.1` (6 минут для «Профи»), лимиты окна по 30000. Рубильник: `ASSISTANT_DAILY_BUDGET_USD=0`.

SSE за Apache: в `ProxyPass /api` добавить `flushpackets=on`, иначе ответ придёт одним куском.

### Telegram-бот (режим «Чат GPT», n8n)

Код — `src/assistant-telegram.js`, ноды для n8n — `../scripts/n8n-chat-gpt.json`, миграция — `sql/assistant-telegram.sql`.
n8n шлёт сообщение юзера в режиме `select_type = chat` на `POST /api/assistant/telegram` (вход в режим — `/api/assistant/telegram/start`),
сразу получает 202, а бэк сам отвечает в Telegram через Bot API: «печатает…», текст, картинку, кнопку «Купить генерации» (callback `buy_generation`).
Лимиты, промт, генерация и история — общие с сайтом; диалоги бота — `assistant_conversations.source = 'telegram'`.

- `ASSISTANT_BOT_SECRET` — секрет, n8n шлёт его в заголовке `X-Bot-Secret` (сгенерировать: `openssl rand -hex 24`)
- `ASSISTANT_TG_BOT_TOKEN` — токен бота, которым отвечать; пусто — берётся `TELEGRAM_BOT_TOKEN` (должен быть тот же бот, что в n8n)

### Интернет-поиск (AI-16, Этапы 1–2 — флаги выключены по умолчанию)

Общий модуль — `src/web-search.js` (`createWebSearch({ supabase })` → `searchWeb({ query, region?, requestId, project, signal, userKey })`), фиксированный upstream `POST https://searchapi.api.cloud.yandex.net/v2/web/search`, заголовки `Authorization: Api-Key …`, `x-folder-id`. Статусы: `ok | empty | timeout | rate_limited | unavailable | blocked`, до 5 источников `{ id, title, url, snippet }`. Тайм-аут 4 с (не больше), `redirect: "error"`, без ретраев и второго провайдера, страницы результатов на сервере не скачиваются.

Тело запроса — точная схема `WebSearchRequest` v2 (в OpenAPI `additionalProperties: false`, лишние поля дают HTTP 400; int64 передаются строками):
```json
{
  "query": { "searchType": "SEARCH_TYPE_RU", "queryText": "<запрос>", "familyMode": "FAMILY_MODE_STRICT", "page": "0" },
  "groupSpec": { "groupMode": "GROUP_MODE_FLAT", "groupsOnPage": "5", "docsInGroup": "1" },
  "maxPassages": "2",
  "folderId": "<folderId>",
  "responseFormat": "FORMAT_XML"
}
```
`region` добавляется строкой только при явном значении (IP пользователя и период никогда не подставляются). Лимит запроса — **400 символов и 40 слов** (лимиты Яндекса). Ответ — `rawData` (base64 XML), разбор своим строгим XML-парсером без DTD/сущностей/внешних запросов. По официальным `error-codes`: `<error code="15">` при HTTP 200 — это `empty` (`reason: "no_results"`), а не сбой; `32/55` → `rate_limited`, `1/2/18/19/37/10002/100` → `blocked`, `31/33/42/44/48` → `unavailable`. Синхронная квота Яндекса — **1 запрос в секунду**: при пакетном прогоне выдерживать ≥1,15 с между стартами вызовов.

Квоты и учёт расходов (`sql/web-search-quota.sql` — идемпотентный SQL; применять к целевому Supabase окружения только по согласованию, на боевую БД при подготовке этапа ещё не применялся):
- Атомарные счётчики `web_search_consume_quota` (`pg_advisory_xact_lock`, повтор `requestId` → `duplicate_request`). Режимы счётчиков задаются вызовом `searchWeb`: по умолчанию (`subjectScope: "day"`, `projectScope: "total"`, лимиты `3 / 100 / 100`) — так ходит VIBE GPT, его поведение не менялось. Для веб-ассистента Nano Banana вызывается с `subjectScope: "session"`, `userLimit: 3` (3 на сессию чата = на `conversation_id`, без привязки к суткам), `projectLimit: 0` и `globalLimit: 0` — общие, проектные и суточные лимиты поиска там не применяются, их счётчики в `web_search_quota_counters` даже не создаются (только `user_session`). Субъект — HMAC-SHA256 от `userKey` с ключом `apiKey`, сырой `userKey` и запросы не сохраняются. Без доступного хранилища квот платный вызов не выполняется (fail-closed), включая таймаут `consume` — `WEB_SEARCH_QUOTA_TIMEOUT_MS` (`3000`, максимум 3000 мс).
- Исход каждой допущенной попытки однократно закрывается через RPC `web_search_record_result` (status, latency_ms, sources_count, provider_called, cost_rub, tariff_bucket, finished_at).
- Стоимость считается по **инициированным** запросам Яндекса: день (08:00–23:59 МСК) `0,488 ₽`, ночь (00:00–07:59 МСК) `0,366 ₽` за вызов (`0,488`/`0,366` в `cost_rub`). Отказы до квоты (`sensitive_query`, `query_too_long`, выключенный флаг, лимит квоты) строку попытки не создают и стоят 0 ₽. Расходы на поиск лежат в `web_search_attempts.cost_rub` (RUB) **отдельно** от токенов LaoZhang (`cost_usd` / `api_usage`, USD).
- Статистика по проектам: RPC `web_search_project_stats(p_project)` и закрытый `GET /api/internal/web-search/stats` (опционально `?project=vibe-gpt`). Доступ только с заголовком `X-Web-Search-Key` = `WEB_SEARCH_STATS_SECRET` (если не задан — fallback на `WEB_SEARCH_N8N_INTERNAL_SECRET`), только `GET`, без браузерных `Origin`/`Sec-Fetch-*` и без CORS. Возвращает по каждому проекту попытки, число вызовов провайдера, счётчики по статусам, p95 поиска без таймаутов и сумму `cost_rub` в RUB (`scope: "search_provider_only"`).

Env (значения только в секрет-хранилище целевого окружения; все флаги по умолчанию `false`):
- `YANDEX_SEARCH_API_KEY` — ключ с областью `yc.search-api.execute` сервисного аккаунта с ролью `search-api.webSearch.user` в выделенном каталоге с привязанным платёжным аккаунтом
- `YANDEX_SEARCH_FOLDER_ID` — Folder ID этого каталога
- `WEB_SEARCH_ENABLED` (`false`) — общий предохранитель платного поиска внутри адаптера (читается на каждый вызов)
- `WEB_SEARCH_NANO_WEB_ENABLED` (`false`) — отдельный вход: веб-ассистент сайта (`web_search: true` в `POST /api/assistant/chat`, читается на каждый запрос)
- Доступ по тарифу (без allowlist): поиск доступен **всем платным пользователям** Nano Banana — при активном `assistant_tier` (`pro`/`mega`/`ultra`, не истёк срок) и включённом флаге `WEB_SEARCH_NANO_WEB_ENABLED`. Free (`tier: null`) получает `web_search_enabled: false` в `GET /api/assistant/state` и 403 `WEB_SEARCH_PAID_ONLY` на `web_search: true` с 0 вызовов Яндекса (обычный чат Free работает). Allowlist `WEB_SEARCH_NANO_ALLOW_CHAT_IDS` не используется.
- `WEB_SEARCH_VIBE_ENABLED` (`false`) — отдельный вход: закрытый `POST /api/internal/web-search` для тестовой копии VIBE GPT
- `WEB_SEARCH_N8N_INTERNAL_SECRET` — отдельный секрет только для n8n, заголовок `X-Web-Search-Key`; на сервере привязан к `project: "vibe-gpt"` (`project` из тела запроса игнорируется)
- `WEB_SEARCH_STATS_SECRET` — отдельный секрет для чтения `/api/internal/web-search/stats` (опционально)
- `WEB_SEARCH_USER_DAILY_LIMIT` (`3`), `WEB_SEARCH_PROJECT_TOTAL_LIMIT` (`100`), `WEB_SEARCH_GLOBAL_TOTAL_LIMIT` (`100`) — дефолтные лимиты попыток для режима `day`/`total` (только VIBE GPT; веб-вход Nano Banana их не использует); `WEB_SEARCH_NANO_SESSION_LIMIT` (`3`) — поисков на одну сессию чата (диалог) в веб-ассистенте Nano Banana; `WEB_SEARCH_TIMEOUT_MS` (`4000`, жёстко ограничено сверху 4000)
- `WEB_SEARCH_DAY_PRICE_RUB_PER_1000` (`488`), `WEB_SEARCH_NIGHT_PRICE_RUB_PER_1000` (`366`) — тарифы для расчёта `cost_rub`

Правила маршрута `POST /api/internal/web-search`: только `POST`, `Origin` или `Sec-Fetch-Site` → 403 (из браузерного JS не вызвать, CORS-заголовков нет), тело до 16 КБ, обязательные `query` и `user_key` (для дневной квоты), необязательные `requestId` и `region`. Ответ содержит `status`, `sources` (при `ok`), `latency_ms` и безопасный `reason`. Переадресаций нет, ключ Яндекса в n8n не передаётся.

Веб-ассистент: необязательный булев `web_search` в `POST /api/assistant/chat`. Поиск только по текущему `message` без вложений (иначе 400 `WEB_SEARCH_ATTACHMENTS`), после авторизации, дедупликации `request_id`, лимитов и бюджетного допуска, до вызова модели, с тем же `AbortSignal`. На поисковом ходе генерация изображений и файлов отключены (`tools` и `tool_choice` не передаются модели). Модель получает только ID, заголовки и фрагменты пассажей (≤1200 токенов блока): `<modtime>`/`pageDate` модели не передаётся и наружу не выходит — даты события/публикации/релиза модель называет только если они прямо есть в тексте фрагментов. Блок «Источники:» и `done.sources` содержат только процитированные моделью проверенные ID; если модель не нашла подтверждения и не процитировала ни одного источника — текст ответа отдаётся без блока «Источники:» и с `sources: []`. События SSE: `search_status` (`{ text: "Ищу источники…" }`), затем `meta`, проверенный буферизованный `delta` и `done` с полем `sources: [{id,title,url}]` (и `web_search: true`, `search_status`; при сбое поиска модель не вызывается, `sources` пустой, текст честно сообщает, что источников нет). При цитировании в `content` сохранённого ответа есть раздел `Источники:` с серверными ссылками, поэтому повтор по `request_id` (`replayed: true`) и перезагрузка истории показывают те же ссылки без нового поиска. В `GET /api/assistant/state` добавлено `web_search_enabled` (`true` только при включённом флаге `WEB_SEARCH_NANO_WEB_ENABLED`, наличии адаптера и платном тарифе — для всех платных пользователей). Лимит веб-поиска — **3 на одну сессию чата (`conversation_id`)** на сервере (не в сутки, общие и суточные лимиты поиска убраны): при первом поиске нового чата диалог создаётся до вызова провайдера, сразу уходит `meta` с `conversation_id` (фронт пишет `?c=<id>` в URL до завершения ответа), поэтому перезагрузка страницы счётчик не сбрасывает; «Новый чат» = новая сессия с новыми 3 поисками. 4-й поиск в том же чате получает `search_status: "blocked"` и текст с предложением начать новый чат или продолжить без поиска — без вызова Яндекса и без вызова/списаний модели. Бюджетные/оконные лимиты самого ассистента, дедуп `request_id` и рубильники `WEB_SEARCH_ENABLED` / `WEB_SEARCH_NANO_WEB_ENABLED` сохраняются; каждый вызов провайдера по-прежнему пишется в учёт расходов `web_search_attempts.cost_rub` отдельно от токенов LaoZhang. При ответе сервера `403 WEB_SEARCH_DISABLED` или `403 WEB_SEARCH_PAID_ONLY` фронт сразу скрывает кнопку поиска в открытой вкладке (`setWebSearchAvailable(false)`). Обычные сообщения (включая чат Free), Telegram-адаптер и `runChatTurn` без `webSearch` работают как раньше.

Тестовая копия VIBE GPT в n8n (`../scripts/n8n-vibe-gpt-web-search-test.json`): `n8n Variables` (`$vars`) не используются — конфиг задаётся константой `PILOT_CFG` в начале кода узла `Search Guard` (`ENABLED` `false` по умолчанию, `TESTERS` `[]`, `PLANS` `['pro','max']`, `FIXTURES` `true` по умолчанию, `REGION` `''`, `BACKEND_URL` `'http://127.0.0.1:3000'`). Секрет backend задаётся отдельно в Header Auth credential узла `Search Internal HTTP` (`X-Web-Search-Key`). Фоновый `Typing loop: start` в копии выключен (`disabled: true`). Ответ для Telegram собирается через `Search After Finish` → `Search MD to HTML` с `disable_web_page_preview: true`, резерв бюджета модели всегда закрывается через `Search Finish API Usage` (включая 429, таймаут и ошибку до вызова LLM).

Откат по входам: `WEB_SEARCH_VIBE_ENABLED=false` и/или `PILOT_CFG.ENABLED=false` (либо `PILOT_CFG.FIXTURES=true`) для VIBE GPT, `WEB_SEARCH_NANO_WEB_ENABLED=false` для сайта, общий предохранитель `WEB_SEARCH_ENABLED=false`. Обычный чат продолжает работать.

Локальный стенд ручной проверки (без изменения прода): `node ../scripts/dev-web-search-local.mjs` → `http://127.0.0.1:3000/assistant/` (без ключей в `backend/.env.web-search-test` работает на фикстурах за 0 ₽; с `YANDEX_SEARCH_API_KEY` и `YANDEX_SEARCH_FOLDER_ID` — ходит в живой Yandex Search API). На стенде тестеры создаются с тарифом Pro, в верхнем баннере есть кнопка переключения тарифа Pro/Free (и ручка `POST /__dev/tier` с `{tier, chatId}`). Скрипт живого пилота 24 эталонных запросов — `../scripts/web-search-pilot/run-pilot.mjs` (запуск только с `--confirm-paid`, жёсткий стоп по числу вызовов ≤100 и бюджету ≤48,80 ₽, эталоны в `ground-truth.json` зафиксированы заранее).

Локальные тесты без сети и ключей: `npm test` (42 теста Node `node:test`, fetch/Postgres/Supabase подменены моками и фикстурами; из корня репозитория `node --test scripts/tests/*.test.mjs` — 48 проверок фронта и графа n8n).

### Надёжное сохранение и история ассистента

Перед выкладкой бэкенда выполни [assistant-requests.sql](sql/assistant-requests.sql) после ранее установленной схемы ассистента, включая assistant-window.sql и assistant-files.sql. Миграция добавляет недостающую колонку `assistant_conversations.source`, служебный реестр и RPC. Отдельно `assistant-telegram.sql` запускать не требуется. Его индекс по пользователю и каналу нужен только для ускорения поиска последнего чата в Telegram. Затем выкати бэкенд, а следом страницу /assistant/ с её JS и CSS.

- `POST /api/assistant/chat` принимает необязательный UUID `request_id`. Клиент передаёт один и тот же ID при повторе той же попытки. Завершившийся повтор возвращает событие `done` с `replayed: true`, без вызова модели. Новый результат считается сохранённым после `done` с `failed: false`. `meta` с ID нового диалога приходит после записи в БД.
- `POST /api/assistant/requests/:id/cancel` отмечает активный запрос пользователя как отменённый. Если транзакция сохранения уже прошла, результат остаётся в истории и возвращается при повторе с тем же ID.
- `POST /api/assistant/generate` и `POST /api/assistant/messages/:id/regenerate` также принимают `request_id`. При повторном успехе ответ содержит `replayed: true` и `conversation_id`. Картинку можно открыть из истории.
- `GET /api/assistant/conversations?q=...&before=...` ищет по своим чатам и сообщениям. Для следующей страницы передай `next_cursor` как `before`. `PATCH /api/assistant/conversations/:id` принимает `title` длиной до 100 символов.
- В Supabase открой **Storage → assistant-images → Edit bucket**. Если выключатель **Public bucket** включён, выключи его. До выкладки проверь текущую выдачу подписанных ссылок на тестовом аккаунте. После переключения авторизованному владельцу должны открываться его изображения, публичный URL того же объекта должен перестать работать. Изменение прежнего флага не входит в SQL. Новый бакет создаётся приватным.
- После выкладки проверь на тестовом аккаунте сохранение ответа после обновления, повтор после разрыва связи, отмену, списание одной генерации с картинкой и разделение доступа владельца и другого аккаунта. В Метрике проверь успешную цель после сохранения и `billing_open` с `source=assistant`.

## HTTP-статистика для AI Business Manager

Перед обновлением API примени `sql/http-request-stats.sql` в Supabase SQL Editor.
В переменных окружения API задай отдельный случайный секрет `HTTP_STATS_TOKEN`.
В n8n сохрани его в Header Auth credential, имя заголовка `Authorization`, значение `Bearer <секрет>`.

`GET /api/internal/http-stats?from=2026-12-19T00:00:00Z&to=2026-12-20T00:00:00Z`

Период задаётся ISO 8601 с часовым поясом, начало включительно, конец исключительно.
Время относится к моменту завершения запроса или разрыва соединения.
Успех — завершённый ответ 2xx. `errors_429` входит в `errors_4xx`.
`timeouts` — HTTP 408/504 и событие тайм-аута сокета во время запроса. Разрывы до окончания ответа
учитываются отдельно (`interrupted`), поскольку их причина может быть неизвестна.
Тайм-ауты прокси или HTTP-парсера до входа в Express в эту статистику не попадают.
Время ответа измеряется в миллисекундах от начала middleware до завершения/разрыва
ответа, P95 вычисляется по всем выборкам в PostgreSQL, а не по средним маршрутов.
`avg_ms` и `p95_ms` равны `null` при отсутствии данных.

Пример ответа (числа условные):

```json
{
  "from": "2026-12-19T00:00:00.000Z",
  "to": "2026-12-20T00:00:00.000Z",
  "totals": {"requests": 100, "successful": 90, "redirects": 0, "errors_4xx": 6, "errors_429": 2, "errors_5xx": 4, "timeouts": 1, "interrupted": 0, "avg_ms": 1200, "p95_ms": 3400},
  "routes": [{"method": "POST", "route": "/api/generate-image/requests", "requests": 100, "successful": 90, "redirects": 0, "errors_4xx": 6, "errors_429": 2, "errors_5xx": 4, "timeouts": 1, "interrupted": 0, "avg_ms": 1200, "p95_ms": 3400}]
}
```

Коды ответа: `400` — неверный период, `401` — неверный или отсутствующий секрет,
`503` — не настроен секрет/БД или статистика временно недоступна.
Маршруты с параметрами хранятся как шаблоны (`/api/news/:id/image`), неизвестные —
`[unmatched]`. В БД записываются только метод, шаблон маршрута, статус, длительность,
время завершения, признаки тайм-аута/разрыва и случайный ID записи. История сохраняется
в Supabase между перезапусками. Запись асинхронная, ошибки БД повторяются через 5 секунд.
При обычном завершении API ожидает запись очереди до 10 секунд.
При аварийном завершении процесса или недоступности БД при остановке возможна потеря ещё не записанных событий в очереди;
при длительной недоступности БД очередь ограничена 10 000 событиями. Метрики не блокируют
работу пользовательских запросов.

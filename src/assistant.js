import { randomUUID } from "node:crypto";
// ИИ-ассистент (/assistant): чат с моделью через laozhang (OpenAI-compatible, SSE)
// Инструменты создают картинки и документы.
//
// Юзер видит только процент использования. Внутри — «единицы»:
//   units = tokens_in + tokens_out * ASSISTANT_OUT_WEIGHT
// Все лимиты и цены — в env, см. README.

import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createImageStore } from "./assistant-images.js";
import { createAssistantFile } from "./assistant-create-file.js";
import { createFileStore } from "./assistant-files.js";
import { registerTelegramRoutes } from "./assistant-telegram.js";
import { imageModelName, parseAssistantImageOptions } from "./assistant-image-options.js";
import {
  SOURCES_MAX_TOKENS,
  buildSourcesPromptBlock,
  finalizeSearchAnswer,
  searchFailureText,
  searchSystemPrompt,
} from "./web-search.js";

const SYSTEM_PROMPT_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  "../prompts/assistant-system.md"
);

const num = (name, fallback) => {
  const raw = Number(String(process.env[name] ?? "").replace(/^['"]|['"]$/g, ""));
  return Number.isFinite(raw) && String(process.env[name] ?? "").trim() !== ""
    ? raw
    : fallback;
};
const str = (name, fallback) =>
  String(process.env[name] ?? "").trim().replace(/^['"]|['"]$/g, "") || fallback;

const CFG = {
  model: str("ASSISTANT_MODEL", "gpt-6-luna"),
  modelLabel: str("ASSISTANT_MODEL_LABEL", "GPT-6 Luna"),
  apiUrl: str("ASSISTANT_API_URL", "https://api.laozhang.ai/v1/chat/completions"),
  priceIn: num("ASSISTANT_PRICE_IN", 0.1), // $ за 1M входных токенов
  priceOut: num("ASSISTANT_PRICE_OUT", 0.5), // $ за 1M выходных
  maxTokens: num("ASSISTANT_MAX_TOKENS", 2500), // хватает на подробное описание фото и код
  // gpt-6-luna в Chat Completions умеет tools только при reasoning_effort=none
  reasoningEffort: str("ASSISTANT_REASONING_EFFORT", "none"),
  outWeight: num("ASSISTANT_OUT_WEIGHT", 5),
  trialUnits: num("ASSISTANT_TRIAL_UNITS", 100_000),
  tierDays: num("ASSISTANT_TIER_DAYS", 30),
  // Окно лимита уровня (как у Claude): открывается первым запросом, живёт N часов
  hardCapUnits: num("ASSISTANT_HARD_CAP_UNITS", 3_000_000),
  dailyBudgetUsd: num("ASSISTANT_DAILY_BUDGET_USD", 1),
  minIntervalMs: num("ASSISTANT_MIN_INTERVAL_MS", 2000),
  maxMessageChars: num("ASSISTANT_MAX_MESSAGE_CHARS", 2000),
  historyMessages: num("ASSISTANT_HISTORY_MESSAGES", 15),
  timeoutMs: num("ASSISTANT_TIMEOUT_MS", 60_000),
  bucket: str("ASSISTANT_IMAGES_BUCKET", "assistant-images"),
  // Секрет для запросов от n8n (Telegram-бот): заголовок X-Bot-Secret
  botSecret: str("ASSISTANT_BOT_SECRET", ""),
  imageTtlDays: num("ASSISTANT_IMAGE_TTL_DAYS", 5), // потом файлы удаляются, текст остаётся
  docMaxChars: num("ASSISTANT_DOC_MAX_CHARS", 20_000), // текста из одного файла в модель
  filesBucket: str("ASSISTANT_FILES_BUCKET", "assistant-files"),
  // Отдавать модели прикреплённые фото картинками (vision). false — только пути текстом.
  vision: str("ASSISTANT_VISION", "true") !== "false",
};

/** Уровни по возрастанию. У каждого свой лимит и длительность окна. */
const TIERS = {
  pro: { rank: 1, label: "Профи", windowHours: num("ASSISTANT_WINDOW_HOURS_PRO", 3), windowUnits: num("ASSISTANT_WINDOW_UNITS_PRO", 75_000) },
  mega: { rank: 2, label: "Мега", windowHours: num("ASSISTANT_WINDOW_HOURS_MEGA", 2), windowUnits: num("ASSISTANT_WINDOW_UNITS_MEGA", 150_000) },
  ultra: { rank: 3, label: "Ультра", windowHours: num("ASSISTANT_WINDOW_HOURS_ULTRA", 1), windowUnits: num("ASSISTANT_WINDOW_UNITS_ULTRA", 300_000) },
};

/** Флаг читается на каждом запросе: рубильник без правок кода. */
const enforceLimit = () => str("ASSISTANT_ENFORCE_LIMIT", "true") !== "false";

/** Отдельный рубильник поиска для веб-ассистента сайта (по умолчанию выключен). Доступ — всем платным пользователям. */
const nanoWebSearchEnabled = () => str("WEB_SEARCH_NANO_WEB_ENABLED", "false") === "true";

/** Сколько фото юзер может прикрепить к сообщению (как на обычной генерации). */
const MAX_IMAGES = 4;
/** И сколько документов / файлов с кодом. */
const MAX_FILES = 3;

// assistant_messages.image_url: path в бакете (не ссылка). У сообщений юзера — до 4 path
// через перевод строки. Ссылки наружу — только подписанные, см. assistant-images.js.

const ASPECT_TO_SIZE = {
  "1:1": "1024x1024",
  "3:4": "1024x1536",
  "9:16": "1024x1536",
  "4:3": "1536x1024",
  "16:9": "1536x1024",
};

const TOOLS = [
  {
    type: "function",
    function: {
      name: "generate_image",
      description:
        "Сгенерировать изображение по готовому промту. Вызывать только когда запрос юзера понятен и уточнять больше нечего. Стоит юзеру 1 генерацию.",
      parameters: {
        type: "object",
        properties: {
          prompt: { type: "string", description: "Детальный промт на английском" },
          aspect_ratio: { type: "string", enum: Object.keys(ASPECT_TO_SIZE) },
          reference_images: {
            type: "array",
            items: { type: "string" },
            maxItems: 4,
            description:
              "Пути фото (до 4): из пометки [Юзер прикрепил фото: …] или image_path прошлой генерации, если юзер хочет её доработать",
          },
        },
        required: ["prompt"],
      },
    },
  },
];

const FILE_TOOL = {
  type: "function",
  function: {
    name: "create_file",
    description: "Создать скачиваемый Excel или Word с нуля или по прочитанным вложениям.",
    parameters: {
      type: "object",
      properties: {
        format: { type: "string", enum: ["xlsx", "docx"] },
        filename: { type: "string" },
        sheet_name: { type: "string" },
        rows: {
          type: "array",
          maxItems: 300,
          items: {
            type: "array",
            maxItems: 50,
            items: {
              anyOf: [
                { type: "string" }, { type: "number" }, { type: "boolean" }, { type: "null" },
                {
                  type: "object",
                  properties: { formula: { type: "string" } },
                  required: ["formula"],
                },
              ],
            },
          },
        },
        title: { type: "string" },
        text: { type: "string", description: "Текст Word. Новая строка начинает абзац." },
      },
      required: ["format", "filename"],
    },
  },
};

const FILE_RULES = `
- На вопрос «Что ты умеешь?» среди возможностей упомяни, что можешь читать вложения и создавать скачиваемые файлы Excel (.xlsx) с формулами и Word (.docx) с текстом. Можно создать новый файл с нуля или по данным из вложения.
- Если пользователь только спрашивает, умеешь ли ты создавать файлы, ответь словами. Если он просит создать конкретный Excel или Word, вызови create_file. Готовый файл автоматически появится в чате с кнопкой «Скачать».
- Если просят готовую презентацию, PowerPoint, PDF или другой формат, которого нет у create_file, объясни ограничение. Можешь предложить подготовить содержание прямо в чате. Не вызывай create_file для подмены запрошенного формата. Считай «ppxt» опечаткой в «pptx».
- Для Excel передавай заголовок и данные в rows, а формулу — объектом {"formula":"B2*D2/C2+E2"}. Поддерживаются ссылки в пределах листа и обычные функции SUM, AVERAGE, IF, ROUND. Для Word передавай title и text.
- Если вложение прочитано частично, явно скажи, что новый файл построен на доступной части данных.`;

const UNSUPPORTED_FILE_REPLY = "Пока не умею создавать PowerPoint и PDF. Могу набросать содержание прямо в чате. Из скачиваемых файлов доступны Word (.docx) и Excel (.xlsx).";

function asksForUnsupportedFile(message) {
  const request = message.match(/^(?:пожалуйста[, ]+)?(?:создай|сделай|подготовь|собери|сгенерируй|сохрани|выгрузи)\s+(?:мне\s+)?(.+)/isu)?.[1];
  if (!request) return false;

  const format = request.match(/(?<![\p{L}\d])формат[е]?\s*[.:]?\s*(powerpoint|pptx?|ppxt|pdf|word|docx?|excel|xlsx?)(?![\p{L}\d])/iu)?.[1]?.toLowerCase();
  if (format) return /^(?:powerpoint|pptx?|ppxt|pdf)$/.test(format);

  if (/^(?:(?:файл|документ)\s+)?(?:word|\.?docx?|excel|\.?xlsx?)(?![\p{L}\d])/iu.test(request)) return false;
  return /^(?:(?:файл|документ)\s+)?(?:\.?pdf|\.?pptx?|\.?ppxt|powerpoint|пр[еи]з[еи]нтацию)(?![\p{L}\d])/iu.test(request);
}

/**
 * Технические правила поверх prompts/assistant-system.md — чтобы правка промта
 * не сломала поведение инструмента. Дописываются в конец системного промта.
 */
const TOOL_RULES = `
Правила работы с generate_image (обязательны):
- Ты обычный чат-собеседник. Отвечай на вопросы и болтай как обычно, картинку генерируй только когда юзер явно попросил картинку.
- Если в запросе не хватает деталей (что изображено, стиль, формат) — сначала задай уточняющие вопросы и дождись ответа. Не вызывай generate_image в том же ответе, где задаёшь вопрос.
- Не додумывай запрос за юзера и не генерируй «пример», если он не просил.
- Картинка показывается юзеру автоматически: не вставляй в текст ссылки, пути и markdown-картинки.
- reference_images — только фото из текущего сообщения юзера (пометка «[Юзер прикрепил фото: …]») или картинка из твоего прошлого ответа (image_path), если юзер хочет доработать именно её. Других путей нет — не выдумывай.
- Референс = редактирование: модель меняет само фото, а не «вдохновляется». Передавай его, только если нужно изменить именно это фото (сохранить лицо, позу, композицию). Если просят «в таком же стиле» или «по мотивам» — опиши стиль словами в промте и фото не передавай, иначе выйдет копия.
- Если generate_image вернул ошибку — коротко и по-человечески объясни, что случилось и что делать дальше.`;

/** Объяснение ошибки за модель, если она промолчала после неудачного generate_image. */
function toolFallbackText(output) {
  switch (output?.error) {
    case "file_failed":
      return `Файл не получилось создать. ${output.message || "Попробуй ещё раз."}`;
    case "insufficient_balance":
      return "Не хватает генераций на балансе, картинку не сделал и ничего не списал. Пополни баланс — и продолжим.";
    case "storage_failed":
      return "Картинка получилась, но не удалось её сохранить. Генерация не списана, попробуй ещё раз."
    case "GENERATION_SAFETY":
    case "TRANSPARENT_SAFETY":
      return "Модерация нейросети не пропустила этот запрос. Генерация не списана — давай переформулируем.";
    default:
      return `Картинка не получилась${
        output?.message ? `: ${output.message}` : ""
      }. Генерация не списана, попробуй ещё раз.`;
  }
}

/* ---------- Время по Москве ---------- */

const mskToday = (date = new Date()) =>
  date.toLocaleDateString("en-CA", { timeZone: "Europe/Moscow" }); // YYYY-MM-DD

const mskDayStartIso = () => `${mskToday()}T00:00:00+03:00`;

/* ---------- Уровни и лимиты ---------- */

function activeTier(user, now = Date.now()) {
  const tier = user?.assistant_tier;
  const until = Date.parse(user?.assistant_tier_until || "");
  return TIERS[tier] && Number.isFinite(until) && until > now ? tier : null;
}

/**
 * Поля для update user_settings при оплате пакета. Уровень не понижаем:
 * Профи поверх активной Меги оставляет Мегу, но продлевает на 30 дней.
 */
export function assistantTierGrant(user, planTier) {
  if (!TIERS[planTier]) return {};
  const current = activeTier(user);
  const tier =
    current && TIERS[current].rank > TIERS[planTier].rank ? current : planTier;
  return {
    assistant_tier: tier,
    assistant_tier_until: new Date(
      Date.now() + CFG.tierDays * 24 * 60 * 60 * 1000
    ).toISOString(),
  };
}

/** Подписи для карточки пакета в порядке показа. */
export function assistantPlanLines(planTier) {
  const numbers = new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 1 });
  const plan = TIERS[planTier];
  if (!plan) {
    return ["Пробный ИИ-ассистент", `${numbers.format(CFG.trialUnits)} единиц разово`];
  }
  const hours = new Intl.NumberFormat("ru-RU", {
    style: "unit", unit: "hour", unitDisplay: "long",
  }).format(plan.windowHours);
  const multiplier = plan.windowUnits / TIERS.pro.windowUnits;
  return [
    `ИИ-ассистент на ${CFG.tierDays} дней`,
    `${numbers.format(plan.windowUnits)} единиц за окно`,
    ...(multiplier > 1 ? [`${numbers.format(multiplier)}× лимит «Профи»`] : []),
    plan.windowHours === 1 ? "Сброс каждый час" : `Сброс каждые ${hours}`,
  ];
}

/** Ник для приветствия и промта: username из профиля (как у бота), иначе имя. */
const usernameOf = (user) =>
  String(user?.display_name || user?.first_name || user?.username || user?.name || "")
    .trim()
    .replace(/^@+/, "");

/** Активное окно юзера или null, если окна нет либо оно истекло. */
function activeWindow(user, tier, now = Date.now()) {
  const start = Date.parse(user?.assistant_window_start || "");
  const resetAt = start + TIERS[tier].windowHours * 60 * 60 * 1000;
  if (!Number.isFinite(resetAt) || now >= resetAt) return null;
  return { start, resetAt, units: Number(user?.assistant_window_units) || 0 };
}

/** Расход за сутки МСК — только для скрытого потолка. */
const dayUnitsOf = (user) =>
  user?.assistant_day_date === mskToday() ? Number(user?.assistant_day_units) || 0 : 0;

/** Что видит фронт: только проценты, без токенов и единиц. */
function computeState(user) {
  const tier = activeTier(user);
  const win = tier ? activeWindow(user, tier) : null;
  const limit = tier ? TIERS[tier].windowUnits : CFG.trialUnits;
  const used = tier ? win?.units || 0 : Number(user?.assistant_trial_units_used) || 0;
  const exhausted = used >= limit;
  const hardCapped = dayUnitsOf(user) >= CFG.hardCapUnits;

  let blockReason = null;
  if (hardCapped) blockReason = "hard_cap";
  else if (enforceLimit() && exhausted) blockReason = tier ? "window" : "trial";

  return {
    mode: tier ? "tier" : "trial",
    tier,
    tier_label: tier ? TIERS[tier].label : "Базовый",
    tier_until: tier ? user.assistant_tier_until : null,
    percent: Math.min(100, Math.round((used / Math.max(1, limit)) * 100)),
    // Когда лимит окна снова полный. null — окно не открыто, лимит полный.
    window_resets_at: win ? new Date(win.resetAt).toISOString() : null,
    blocked: Boolean(blockReason),
    block_reason: blockReason,
  };
}

function remainingBudget(user, state) {
  const window = state.tier ? activeWindow(user, state.tier) : null;
  const allowance = state.tier
    ? TIERS[state.tier].windowUnits - (window?.units || 0)
    : CFG.trialUnits - (Number(user?.assistant_trial_units_used) || 0);
  const plan = enforceLimit() ? allowance : Infinity;
  const daily = CFG.hardCapUnits - dayUnitsOf(user);
  return {
    units: Math.max(0, Math.min(plan, daily)),
    reason: daily <= plan ? "hard_cap" : state.tier ? "window" : "trial",
  };
}

/**
 * Поля user_settings после ответа на units единиц. Окно открывается первым
 * запросом, когда активного нет (startedAt — момент запроса). Пока уровень
 * активен, пробный не тратится.
 */
function usageUpdateFor(user, tier, units, startedAt) {
  const update = {
    assistant_day_units: dayUnitsOf(user) + units,
    assistant_day_date: mskToday(),
  };
  if (tier) {
    const win = activeWindow(user, tier, startedAt);
    update.assistant_window_start = new Date(win ? win.start : startedAt).toISOString();
    update.assistant_window_units = (win?.units || 0) + units;
  } else {
    update.assistant_trial_units_used = (Number(user?.assistant_trial_units_used) || 0) + units;
  }
  return update;
}

/* ---------- Дневной бюджет в $ на всех ---------- */

const budget = { day: "", spent: 0, checkedAt: 0 };

async function spentTodayUsd(supabase) {
  const day = mskToday();
  if (budget.day === day && Date.now() - budget.checkedAt < 30_000) {
    return budget.spent;
  }
  const { data, error } = await supabase
    .from("assistant_messages")
    .select("cost_usd")
    .gte("created_at", mskDayStartIso())
    .gt("cost_usd", 0);
  if (error) throw error;
  budget.day = day;
  budget.spent = (data || []).reduce((sum, row) => sum + Number(row.cost_usd || 0), 0);
  budget.checkedAt = Date.now();
  return budget.spent;
}

/* ---------- Модель ---------- */

/**
 * Один вызов модели со стримом. onText — каждый кусок текста.
 * Возвращает { text, toolCalls, usage, finishReason }.
 */
const toolsFor = (allowFiles) => allowFiles ? [...TOOLS, FILE_TOOL] : TOOLS;

async function streamCompletion({ apiKey, messages, signal, onText, allowFiles = false, maxTokens = CFG.maxTokens, tools = undefined }) {
  const effectiveTools = tools === undefined ? toolsFor(allowFiles) : Array.isArray(tools) ? tools : [];
  const response = await fetch(CFG.apiUrl, {
    method: "POST",
    signal,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model: CFG.model,
      messages,
      ...(effectiveTools.length ? { tools: effectiveTools } : {}),
      max_completion_tokens: maxTokens,
      reasoning_effort: CFG.reasoningEffort,
      stream: true,
      stream_options: { include_usage: true },
    }),
  });

  if (!response.ok || !response.body) {
    await response.body?.cancel().catch(() => {});
    const err = new Error(`assistant upstream ${response.status}`);
    err.status = response.status;

    throw err;
  }

  const decoder = new TextDecoder();
  const reader = response.body.getReader();
  let buffer = "";
  let text = "";
  let usage = null;
  let finishReason = null;
  let receivedEnd = false;
  /** @type {{ id: string, name: string, arguments: string }[]} */
  const toolCalls = [];

  const handleLine = (line) => {
    const trimmed = line.trim();
    if (!trimmed.startsWith("data:")) return;
    const data = trimmed.slice(5).trim();
    if (data === "[DONE]") receivedEnd = true;
    if (!data || receivedEnd) return;
    let chunk;
    try {
      chunk = JSON.parse(data);
    } catch {
      return;
    }
    if (chunk.usage) usage = chunk.usage;
    const choice = chunk.choices?.[0];
    if (!choice) return;
    if (choice.finish_reason) finishReason = choice.finish_reason;
    const delta = choice.delta || {};
    if (typeof delta.content === "string" && delta.content) {
      text += delta.content;
      onText(delta.content);
    }
    for (const call of delta.tool_calls || []) {
      const i = Number.isInteger(call.index) ? call.index : toolCalls.length;
      toolCalls[i] ||= { id: "", name: "", arguments: "" };
      if (call.id) toolCalls[i].id = call.id;
      if (call.function?.name) toolCalls[i].name += call.function.name;
      if (call.function?.arguments) toolCalls[i].arguments += call.function.arguments;
    }
  };

  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";
    lines.forEach(handleLine);
  }
  buffer += decoder.decode();
  if (buffer) handleLine(buffer);
  if (!receivedEnd && !finishReason) throw new Error("Incomplete assistant stream");

  return { text, toolCalls: toolCalls.filter(Boolean), usage, finishReason };
}

/** Если провайдер не прислал usage в стриме — грубая оценка по символам. */
const estimateTokens = (value) =>
  Math.ceil(String(typeof value === "string" ? value : JSON.stringify(value)).length / 3);

// Провайдер не возвращает точный расход до вызова. Для допуска используем
// консервативную оценку текста, схем инструментов, формата и vision.
const MIN_COMPLETION_TOKENS = 64;
function promptTokenBudget(messages, allowFiles, tools = undefined) {
  const effectiveTools = tools === undefined ? toolsFor(allowFiles) : Array.isArray(tools) ? tools : [];
  const imageTokens = messages.reduce((total, { content }) => total +
    (Array.isArray(content) ? content.reduce((sum, part) => sum + (
      part.type === "image_url" ? (part.image_url?.detail === "low" ? 2048 : 8192) : 0
    ), 0) : 0), 0);
  return Buffer.byteLength(JSON.stringify({
    messages,
    ...(effectiveTools.length ? { tools: effectiveTools } : {}),
  })) + 512 + imageTokens;
}

function completionTokenBudget(messages, allowFiles, units, tools = undefined) {
  const remaining = units - promptTokenBudget(messages, allowFiles, tools);
  return Math.min(CFG.maxTokens, Math.floor(remaining / CFG.outWeight));
}

/* ---------- Роуты ---------- */

/**
 * deps — то, что уже есть в server.js: supabase, auth, юзер, пайплайн генерации.
 */
export function registerAssistantRoutes(app, deps) {
  const {
    supabase,
    requireChatId,
    apiKey,
    usersTable,
    idColumn,
    balanceColumn,
    getUserByChatId,
    createUserIfMissing,
    autoCreateUser,
    runImageGeneration,
    getPricingPlans,
    mapPlanForFrontend,
    webSearch: searchWebForWeb = null,
  } = deps;

  const needDb = (_req, res, next) =>
    supabase ? next() : res.status(500).json({ error: "Supabase не настроен" });

  const lastRequestAt = new Map(); // chatId → ms
  const inFlight = new Set(); // chatId, пока идёт ответ

  const loadUser = async (chatId) => {
    let user = await getUserByChatId(chatId);
    if (!user && autoCreateUser) user = await createUserIfMissing(chatId);
    return user;
  };

  const balanceOf = (user) => {
    const raw = Number(user?.[balanceColumn]);
    return Number.isFinite(raw) ? raw : 0;
  };

  const files = supabase
    ? createFileStore({ supabase, bucket: CFG.filesBucket, maxChars: CFG.docMaxChars })
    : null;
  const filePathsOf = (row) =>
    (Array.isArray(row?.files) ? row.files : []).map((f) => f?.path).filter(Boolean);
  const images = supabase
    ? createImageStore({
        supabase,
        bucket: CFG.bucket,
        ttlDays: CFG.imageTtlDays,
        // Документы удаляются в тот же срок; текст в files_text остаётся
        onPurge: (rows) => files.removePaths(rows.flatMap(filePathsOf)),
      })
    : null;
  images?.startPurgeTimer();

  async function logLimitHit(chatId, reason) {
    const { error } = await supabase
      .from("assistant_limit_hits")
      .insert({ user_id: String(chatId), reason });
    if (error) console.error("assistant limit hit log error", error);
  }

  /** {{tariffs}}: пакеты из user_price — цены в промте всегда как на витрине. Кэш 5 минут. */
  const tariffsCache = { text: "", at: 0 };
  async function tariffsText() {
    if (tariffsCache.text && Date.now() - tariffsCache.at < 5 * 60 * 1000) return tariffsCache.text;
    try {
      const plans = (await getPricingPlans()).map(mapPlanForFrontend);
      const lines = plans
        .sort((a, b) => a.price_rub - b.price_rub)
        .map((p) => `- ${p.name} — ${p.price_rub} ₽: ${p.generations} генераций; ${p.assistant_text}.`);
      if (plans.some((p) => p.assistant_tier)) {
        lines.push(
          "Окно лимита открывается с первого запроса. Длительность окна указана у каждого пакета. " +
            "Единицы ассистента расходуются на вопросы, ответы и работу с файлами. " +
            `Повторная покупка продлевает ассистента на ${CFG.tierDays} дней от даты покупки, генерации складываются.`
        );
      }
      lines.push("Переписка с тобой бесплатна в пределах лимита, картинка — 1 генерация.");
      tariffsCache.text = lines.join("\n");
      tariffsCache.at = Date.now();
    } catch (error) {
      console.error("assistant tariffs for prompt error", error);
    }
    return tariffsCache.text || "Цены — в разделе «Тарифы» на сайте: https://nanobananaa.ru/#pricing";
  }

  /**
   * Системный промт: статичная часть (файл до «# Актуальные тарифы» + TOOL_RULES)
   * идёт первой и не меняется между запросами — так работает кэш провайдера.
   * Тарифы ({{tariffs}}) и ник ({{username}}) — в самом конце.
   */
  async function buildSystemPrompt(username) {
    const file = await readFile(SYSTEM_PROMPT_PATH, "utf8");
    const at = file.search(/^# (Актуальные тарифы|Пользователь)/m);
    const head = (at >= 0 ? file.slice(0, at) : file).trim();
    let tail = at >= 0 ? file.slice(at) : "";
    tail = tail
      .split("\n")
      .filter((line) => !/^\(.*\)$/.test(line.trim())) // пометки для разработчика
      .join("\n")
      .replace(/\{\{username\}\}/g, username || "");
    if (tail.includes("{{tariffs}}")) tail = tail.replace(/\{\{tariffs\}\}/g, await tariffsText());
    return [head, TOOL_RULES.trim(), tail.trim()].filter(Boolean).join("\n\n");
  }

  /** История для модели: системный промт + последние N сообщений диалога. */
  async function buildModelMessages(conversationId, pendingMessage, username = "") {
    const system = await buildSystemPrompt(username);
    const { data, error } = conversationId ? await supabase
      .from("assistant_messages")
      .select("id, role, content, image_url, tool_name, images_deleted_at, files_text")
      .eq("conversation_id", conversationId)
      .order("created_at", { ascending: false })
      .order("id", { ascending: false })
      .limit(Math.max(0, CFG.historyMessages - 1)) : { data: [] };
    if (error) throw error;

    const rows = [...(data || []).reverse(), pendingMessage];

    // Что можно брать в референс: только фото из ТЕКУЩЕГО сообщения и картинки, сгенерированные
    // в ответ на ПРОШЛОЕ сообщение (чтобы доработать «это»). Старые фото из истории — нет:
    // иначе модель тянет их в каждую генерацию, и images/edits выдаёт одну и ту же картинку.
    const userIdx = rows.map((r, i) => (r.role === "user" ? i : -1)).filter((i) => i >= 0);
    const curUserIdx = userIdx[userIdx.length - 1] ?? -1;
    const prevUserIdx = userIdx[userIdx.length - 2] ?? -1;
    const live = (row) => row.image_url && !row.images_deleted_at;
    const allowedRefs = new Set([
      ...(curUserIdx >= 0 && live(rows[curUserIdx]) ? images.splitPaths(rows[curUserIdx].image_url) : []),
      ...rows
        .slice(prevUserIdx + 1, curUserIdx >= 0 ? curUserIdx : rows.length)
        .filter((row) => row.role === "tool" && live(row))
        .map((row) => images.toPath(row.image_url)),
    ]);

    // Модель видит фото юзера. Последнее сообщение с фото — оригинал в высоком качестве
    // (чтобы подробно описать и разглядеть детали), старые — превью 1024px, detail=low.
    const lastPhotoRow = rows.findLast((row) => row.role === "user" && live(row));
    const livePhotoPaths = rows
      .filter((row) => row.role === "user" && row.image_url && !row.images_deleted_at)
      .flatMap((row) => images.splitPaths(row.image_url));
    const signed = CFG.vision && livePhotoPaths.length ? await images.signPaths(livePhotoPaths) : new Map();

    const messages = [{ role: "system", content: system }];
    for (const row of rows) {
      if (row.role === "user") {
        // Текст прикреплённых документов — прямо в сообщении (хранится в БД, файлы могут быть уже удалены)
        const body = row.files_text ? `${row.content}\n\n${row.files_text}` : row.content;
        if (!row.image_url) {
          messages.push({ role: "user", content: body });
        } else if (row.images_deleted_at) {
          messages.push({
            role: "user",
            content: `${body}\n\n[Юзер прикреплял фото, но они удалены через ${CFG.imageTtlDays} дней — попроси прислать заново]`,
          });
        } else {
          const paths = images.splitPaths(row.image_url);
          // Пути (для reference_images) — только у фото текущего сообщения
          const text = paths.some((p) => allowedRefs.has(p))
            ? `${body}\n\n[Юзер прикрепил фото: ${paths.join(" , ")}]`
            : `${body}\n\n[Юзер прикреплял фото раньше — в референс его не передавай, если нужно — попроси прислать заново]`;
          const hi = row === lastPhotoRow;
          const parts = paths
            .map((p) => (hi ? signed.get(p)?.url : signed.get(p)?.preview))
            .filter(Boolean)
            .map((url) => ({ type: "image_url", image_url: { url, detail: hi ? "high" : "low" } }));
          messages.push({
            role: "user",
            content: parts.length ? [{ type: "text", text }, ...parts] : text,
          });
        }
      } else if (row.role === "assistant") {
        const body = [row.content, row.files_text].filter(Boolean).join("\n\n");
        if (body) messages.push({ role: "assistant", content: body });
      } else if (row.role === "tool") {
        // Восстанавливаем пару «вызов инструмента → результат»
        const callId = `call_${row.id}`;
        let toolArgs = row.content || "{}";
        try {
          const { image_options, actual_model, ...originalArgs } = JSON.parse(toolArgs);
          if (image_options || actual_model) toolArgs = JSON.stringify(originalArgs);
        } catch { /* Сохраняем старое представление аргументов. */ }
        messages.push({
          role: "assistant",
          content: null,
          tool_calls: [
            {
              id: callId,
              type: "function",
              function: { name: row.tool_name || "generate_image", arguments: toolArgs },
            },
          ],
        });
        messages.push({
          role: "tool",
          tool_call_id: callId,
          content: JSON.stringify(
            !row.image_url
              ? { ok: false }
              : row.images_deleted_at
                ? { ok: true, image_deleted: true }
                : allowedRefs.has(images.toPath(row.image_url))
                  ? { ok: true, image_path: images.toPath(row.image_url) }
                  : { ok: true } // старая генерация — без пути, в референс не берётся
          ),
        });
      }
    }
    return { messages, allowedRefs };
  }

  const expiresAtOf = (createdAt) =>
    new Date(Date.parse(createdAt || Date.now()) + CFG.imageTtlDays * 24 * 60 * 60 * 1000).toISOString();

  /**
   * Генерация + сохранение в бакет + строка tool в истории. Общая для инструмента
   * модели и кнопки «Сгенерировать снова». Возвращает { ok, image } или { error, message }.
   */
  const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;

  async function beginRequest(chatId, requestId = randomUUID()) {
    const attempt = { p_user: chatId, p_request: requestId, p_attempt: randomUUID() };
    const { data, error } = await supabase.rpc("assistant_begin_request", attempt);
    if (error) throw error;
    if (data.busy || data.replayed) return data;
    return { attempt, cleanup: [] };
  }

  async function releaseRequest(job) {
    if (!job.attempt) return;
    if (job.committed) return;
    const { data, error } = await supabase.from("assistant_requests").delete()
      .eq("user_id", job.attempt.p_user).eq("request_id", job.attempt.p_request)
      .eq("attempt_id", job.attempt.p_attempt).is("result", null).select("attempt_id");
    if (error) console.error("assistant request release failed", error.code);
    if (!job.uncertain || data?.length) {
      await Promise.allSettled(job.cleanup.map((remove) => remove()));
    }
  }

  const usageFields = [
    "assistant_tier", "assistant_tier_until", "assistant_trial_units_used",
    "assistant_window_start", "assistant_window_units", "assistant_day_date", "assistant_day_units",
  ];

  async function finishRequest(job, { conversationId, title, source, messages, imageCost = 0,
    expected = {}, usage = {}, signal }) {
    signal?.throwIfAborted();
    const args = {
      ...job.attempt, p_users_table: usersTable, p_id_column: idColumn, p_balance_column: balanceColumn,
      p_expected: expected, p_usage: usage, p_image_cost: imageCost, p_conversation: conversationId,
      p_title: title, p_source: source || null, p_messages: messages,
    };
    job.uncertain = true;
    let { data, error } = await supabase.rpc("assistant_finish_request", args);
    if (error) ({ data, error } = await supabase.rpc("assistant_finish_request", args));
    if (error) throw error;
    job.uncertain = false;
    job.committed = !data.error;
    return data;
  }

  async function generateAndStore({ chatId, prompt, aspect, refPaths = [], job, signal, imageOptions }) {
    const user = await getUserByChatId(chatId);
    if (balanceOf(user) < 1) {
      return {
        error: "insufficient_balance",
        balance: balanceOf(user),
        message: "У юзера 0 генераций. Ничего не списано. Предложи пополнить баланс.",
      };
    }

    const reqBody = { prompt, size: ASPECT_TO_SIZE[aspect], aspectRatio: aspect };
    const refs = (await Promise.all(refPaths.map(path =>
      images.downloadReference(path, { keepAlpha: Boolean(imageOptions) })
    ))).filter(Boolean);
    if (imageOptions && refs.length !== refPaths.length) {
      return { error: "missing_reference", message: "Не удалось получить исходное фото. Прикрепи его ещё раз." };
    }
    if (refs.length === 1) reqBody.image = refs[0];
    else if (refs.length > 1) reqBody.images = refs;

    const { status, body } = await runImageGeneration(chatId, reqBody, { deferCharge: true, signal, imageOptions });
    signal?.throwIfAborted();
    if (status !== 200 || !body?.images?.length) {
      const code = status === 402 ? "insufficient_balance" : body?.code || "generation_failed";
      return { error: code, balance: body?.balance, message: body?.error || "Генерация не удалась, ничего не списано" };
    }

    const model = imageModelName(body.imageModel);
    const imagePath = await images.saveImage(chatId, body.images[0].data, imageOptions);
    if (imagePath) job.cleanup.push(() => images.removePaths([imagePath]));
    const signed = imagePath ? (await images.signPaths([imagePath])).get(imagePath) : null;
    if (!signed) return { error: "storage_failed", balance: body.balance, message: "Не удалось сохранить картинку. Генерация не списана." };

    const now = new Date().toISOString();
    return {
      ok: true,
      imagePath,
      row: {
        role: "tool", tool_name: "generate_image",
        content: JSON.stringify({
          prompt, aspect_ratio: aspect, ...(refPaths.length ? { refs: refPaths } : {}),
          image_options: imageOptions, actual_model: model,
        }),
        image_url: imagePath, last_viewed_at: now, result_model: model,
      },
      image: {
        path: imagePath, url: signed.url, preview_url: signed.preview, prompt, aspect_ratio: aspect,
        model, image_size: imageOptions?.size, expires_at: expiresAtOf(now),
      },
    };
  }

  async function saveDirectImage(req, conversationId, options) {
    if (req.body?.request_id != null && !uuid.test(String(req.body.request_id))) {
      return { status: 400, error: "invalid_request_id" };
    }
    const job = await beginRequest(req.chatId, req.body?.request_id);
    if (job.busy) return { status: 429, error: "BUSY" };
    if (job.replayed) return { status: 200, ...job.result, replayed: true };
    try {
      const prepared = await generateAndStore({ chatId: req.chatId, job, ...options });
      if (!prepared.ok) return { ...prepared, status: prepared.error === "insufficient_balance" ? 402 : 502 };
      const saved = await finishRequest(job, {
        conversationId, title: "", messages: [prepared.row], imageCost: 1,
      });
      if (saved.error) return { ...saved, status: saved.error === "INSUFFICIENT_BALANCE" ? 402 : 409 };
      return { status: 200, balance: saved.balance, image: { ...prepared.image, id: saved.ids.tool } };
    } finally {
      await releaseRequest(job);
    }
  }

  /** generate_image от модели: разбор аргументов → generateAndStore → события в стрим. */
  async function runGenerateImageTool({ chatId, rawArgs, send, allowedRefs = new Set(), job, signal, imageOptions }) {
    let args = {};
    try {
      args = JSON.parse(rawArgs || "{}");
    } catch {
      return { error: "invalid_arguments" };
    }
    const prompt = String(args.prompt || "").trim();
    if (!prompt) return { error: "empty_prompt" };
    const aspect = ASPECT_TO_SIZE[args.aspect_ratio] ? args.aspect_ratio : "1:1";
    // До 4 фото, как на обычной генерации. Только из папки этого юзера.
    const refPaths = [
      ...(Array.isArray(args.reference_images) ? args.reference_images : []),
      ...(Array.isArray(args.reference_image_urls) ? args.reference_image_urls : []),
    ]
      .map(images.toPath)
      .filter((p) => images.ownsPath(chatId, p) && allowedRefs.has(p))
      .slice(0, MAX_IMAGES);

    send("tool_start", { prompt, aspect_ratio: aspect, image_size: imageOptions?.size });
    const heartbeat = imageOptions ? setInterval(() => send("heartbeat", {}), 15_000).unref() : null;
    try {
      const result = await generateAndStore({ chatId, prompt, aspect, refPaths, job, signal, imageOptions });
      if (!result.ok) {
        send("tool_error", { code: result.error, message: result.message, balance: result.balance });
        return { error: result.error, message: result.message };
      }
      return { ok: true, prepared: result };
    } finally {
      if (heartbeat) clearInterval(heartbeat);
    }
  }

  /** Сообщение-картинка юзера: { row, conv } или null, если чужое. */
  async function ownedToolMessage(chatId, messageId) {
    const { data: row } = await supabase
      .from("assistant_messages")
      .select("id, conversation_id, role, content, image_url")
      .eq("id", messageId)
      .maybeSingle();
    if (!row || row.role !== "tool") return null;
    const { data: conv } = await supabase
      .from("assistant_conversations")
      .select("id")
      .eq("id", row.conversation_id)
      .eq("user_id", chatId)
      .maybeSingle();
    return conv ? { row, conv } : null;
  }

  /* --- «Сгенерировать снова» по сохранённому промту: без модели, −1 генерация --- */
  app.post("/api/assistant/messages/:id/regenerate", requireChatId, needDb, async (req, res) => {
    const chatId = req.chatId;
    if (inFlight.has(chatId)) {
      return res.status(429).json({ error: "Дождись окончания прошлого запроса", code: "BUSY" });
    }
    inFlight.add(chatId);
    try {
      const owned = await ownedToolMessage(chatId, req.params.id);
      if (!owned) return res.status(404).json({ error: "Картинка не найдена" });
      let args = {};
      try {
        args = JSON.parse(owned.row.content || "{}");
      } catch {}
      const prompt = String(args.prompt || "").trim();
      if (!prompt) return res.status(400).json({ error: "У картинки нет промта" });
      const aspect = ASPECT_TO_SIZE[args.aspect_ratio] ? args.aspect_ratio : "1:1";

      // Тот же запрос: промт, формат и те же фото-референсы (если ещё не удалены по сроку)
      const refPaths = (Array.isArray(args.refs) ? args.refs : [])
        .filter((p) => typeof p === "string" && images.ownsPath(chatId, p))
        .slice(0, MAX_IMAGES);
      const imageOptions = parseAssistantImageOptions(args.image_options) || undefined;
      const { status, error, message, ...result } = await saveDirectImage(req, owned.conv.id, { prompt, aspect, refPaths, imageOptions });
      return res.status(status).json(error ? { error: message || "Не удалось сохранить картинку", code: error, balance: result.balance } : result);
    } catch (error) {
      console.error("assistant regenerate error", error);
      return res.status(500).json({ error: "Ошибка сервера" });
    } finally {
      inFlight.delete(chatId);
    }
  });

  /* --- «Попробовать снова» после неудачной генерации: тот же промт напрямую, без модели --- */
  app.post("/api/assistant/generate", requireChatId, needDb, async (req, res) => {
    const chatId = req.chatId;
    const prompt = String(req.body?.prompt || "").trim().slice(0, 4000);
    const aspect = ASPECT_TO_SIZE[req.body?.aspect_ratio] ? req.body.aspect_ratio : "1:1";
    const imageOptions = parseAssistantImageOptions(req.body?.image_options);
    if (imageOptions === null) return res.status(400).json({ code: "INVALID_IMAGE_OPTIONS", error: "Выбери доступные модель и формат изображения." });
    if (!prompt) return res.status(400).json({ error: "Нет промта" });
    if (inFlight.has(chatId)) {
      return res.status(429).json({ error: "Дождись окончания прошлого запроса", code: "BUSY" });
    }
    inFlight.add(chatId);
    try {
      const { data: conv } = await supabase
        .from("assistant_conversations")
        .select("id")
        .eq("id", req.body?.conversation_id)
        .eq("user_id", chatId)
        .maybeSingle();
      if (!conv) return res.status(404).json({ error: "Диалог не найден" });

      const { status, error, message, ...result } = await saveDirectImage(req, conv.id, { prompt, aspect, imageOptions });
      return res.status(status).json(error ? { error: message || "Не удалось сохранить картинку", code: error, balance: result.balance } : result);
    } catch (error) {
      console.error("assistant generate error", error);
      return res.status(500).json({ error: "Ошибка сервера" });
    } finally {
      inFlight.delete(chatId);
    }
  });

  /* --- Статистика: картинку открыли на весь экран или скачали --- */
  app.post("/api/assistant/messages/:id/viewed", requireChatId, needDb, async (req, res) => {
    try {
      const owned = await ownedToolMessage(req.chatId, req.params.id);
      if (!owned) return res.status(404).json({ error: "Не найдено" });
      await supabase
        .from("assistant_messages")
        .update({ last_viewed_at: new Date().toISOString() })
        .eq("id", owned.row.id);
      return res.json({ ok: true });
    } catch (error) {
      console.error("assistant viewed error", error);
      return res.status(500).json({ error: "Ошибка сервера" });
    }
  });

  /* --- Состояние для плашки и шапки --- */
  app.get("/api/assistant/state", requireChatId, needDb, async (req, res) => {
    try {
      const user = await loadUser(req.chatId);
      if (!user) return res.status(401).json({ error: "Пользователь не найден" });
      const st = computeState(user);
      return res.json({
        state: st,
        balance: balanceOf(user),
        model_label: CFG.modelLabel,
        username: usernameOf(user), // для приветствия в новом чате
        image_ttl_days: CFG.imageTtlDays,
        web_search_enabled: nanoWebSearchEnabled(req.chatId) && typeof searchWebForWeb === "function" && Boolean(st.tier),
      });
    } catch (error) {
      console.error("assistant state error", error);
      return res.status(500).json({ error: "Ошибка сервера" });
    }
  });

  /* --- Список диалогов --- */
  app.get("/api/assistant/conversations", requireChatId, needDb, async (req, res) => {
    try {
      const q = String(req.query?.q || "").trim().slice(0, 100);
      const cursor = String(req.query?.before || "");
      const [before, beforeId] = cursor.split("|");
      if (cursor && (!Number.isFinite(Date.parse(before)) || !/^\d+$/.test(beforeId || ""))) {
        return res.status(400).json({ error: "Некорректная страница" });
      }
      const { data, error } = await supabase.rpc("assistant_search_conversations", {
        p_user: req.chatId, p_query: q, p_before: before || null, p_before_id: beforeId || null,
      });
      if (error) throw error;
      const conversations = data.slice(0, 30);
      const last = conversations.at(-1);
      return res.json({
        conversations, next_cursor: data.length > 30 ? `${last.updated_at}|${last.id}` : null,
      });
    } catch (error) {
      console.error("assistant conversations error", error);
      return res.status(500).json({ error: "Ошибка сервера" });
    }
  });

  app.patch("/api/assistant/conversations/:id", requireChatId, needDb, async (req, res) => {
    const title = String(req.body?.title || "").trim();
    if (!/^\d+$/.test(req.params.id) || !title || title.length > 100) {
      return res.status(400).json({ error: "Название должно содержать от 1 до 100 символов" });
    }
    const { data, error } = await supabase.from("assistant_conversations").update({ title })
      .eq("id", req.params.id).eq("user_id", req.chatId).select("id, title").maybeSingle();
    if (error) return res.status(500).json({ error: "Не удалось переименовать чат" });
    if (!data) return res.status(404).json({ error: "Диалог не найден" });
    return res.json({ conversation: data });
  });

  /* --- Удалить переписку: файлы картинок из бакета + диалог (сообщения уйдут каскадом) --- */
  app.delete("/api/assistant/conversations/:id", requireChatId, needDb, async (req, res) => {
    try {
      const { data: conv, error: convError } = await supabase
        .from("assistant_conversations")
        .select("id")
        .eq("id", req.params.id)
        .eq("user_id", req.chatId)
        .maybeSingle();
      if (convError) throw convError;
      if (!conv) return res.status(404).json({ error: "Диалог не найден" });

      const { data: rows, error } = await supabase
        .from("assistant_messages")
        .select("image_url, files")
        .eq("conversation_id", conv.id)
        .or("image_url.not.is.null,files.not.is.null")
        .is("images_deleted_at", null);
      if (error) throw error;
      await Promise.all([
        images.removePaths((rows || []).flatMap((row) => images.splitPaths(row.image_url))),
        files.removePaths((rows || []).flatMap(filePathsOf)),
      ]);

      const { error: deleteError } = await supabase
        .from("assistant_conversations")
        .delete()
        .eq("id", conv.id);
      if (deleteError) throw deleteError;
      return res.json({ ok: true });
    } catch (error) {
      console.error("assistant delete conversation error", error);
      return res.status(500).json({ error: "Не удалось удалить переписку" });
    }
  });

  /* --- Сообщения диалога --- */
  app.get("/api/assistant/conversations/:id/messages", requireChatId, needDb, async (req, res) => {
    try {
      const { data: conv, error: convError } = await supabase
        .from("assistant_conversations")
        .select("id, title")
        .eq("id", req.params.id)
        .eq("user_id", req.chatId)
        .maybeSingle();
      if (convError) throw convError;
      if (!conv) return res.status(404).json({ error: "Диалог не найден" });

      const { data, error } = await supabase
        .from("assistant_messages")
        .select("id, role, content, image_url, images_deleted_at, files, created_at")
        .eq("conversation_id", conv.id)
        .order("created_at", { ascending: true })
        .order("id", { ascending: true });
      if (error) throw error;

      // Подписанные ссылки на все живые картинки диалога — одним запросом
      const rows = data || [];
      const live = (row) => row.image_url && !row.images_deleted_at;
      const signed = await images.signPaths(rows.filter(live).flatMap((row) => images.splitPaths(row.image_url)));

      const messages = rows
        .map((row) => {
          if (row.role === "tool") {
            let args = {};
            try {
              args = JSON.parse(row.content || "{}");
            } catch {}
            if (!row.image_url) return null;
            const link = live(row) ? signed.get(images.toPath(row.image_url)) : null;
            return {
              role: "image",
              id: row.id,
              url: link?.url || null,
              preview_url: link?.preview || null,
              expired: !link, // удалена по сроку (или файла нет) — на фронте заглушка
              expires_at: expiresAtOf(row.created_at),
              prompt: args.prompt || "",
              aspect_ratio: args.aspect_ratio,
              model: args.actual_model,
              image_size: args.image_options?.size,
            };
          }
          if (row.role === "assistant" && !row.content && !row.files?.length) return null;
          const paths = row.role === "user" && row.image_url ? images.splitPaths(row.image_url) : [];
          const photos = live(row) ? paths.map((p) => signed.get(p)).filter(Boolean) : [];
          return {
            role: row.role,
            content: row.content,
            images: photos.map((l) => ({ url: l.url, preview_url: l.preview })),
            images_expired: paths.length - photos.length,
            files: (Array.isArray(row.files) ? row.files : []).map((f) => ({
              name: f.name,
              size: f.size,
              kind: f.kind,
              truncated: f.truncated,
              ...(row.role === "assistant" && {
                download_path: row.images_deleted_at ? null : `/api/assistant/messages/${row.id}/file`,
              }),
            })),
          };
        })
        .filter(Boolean);

      // Статистика возвратов: открыл чат и увидел живые картинки
      const now = new Date().toISOString();
      const shownIds = rows.filter((row) => row.role === "tool" && live(row)).map((row) => row.id);
      void Promise.all([
        supabase.from("assistant_conversations").update({ last_opened_at: now }).eq("id", conv.id),
        shownIds.length
          ? supabase.from("assistant_messages").update({ last_viewed_at: now }).in("id", shownIds)
          : null,
      ]).catch((e) => console.error("assistant opened stats error", e));

      return res.json({ conversation: conv, messages });
    } catch (error) {
      console.error("assistant messages error", error);
      return res.status(500).json({ error: "Ошибка сервера" });
    }
  });

  /* --- Скачивание файла из ответа ассистента --- */
  app.get("/api/assistant/messages/:id/file", requireChatId, needDb, async (req, res) => {
    if (!/^\d+$/.test(req.params.id)) return res.sendStatus(404);
    try {
      const { data: row, error } = await supabase
        .from("assistant_messages")
        .select("files, assistant_conversations!inner(user_id)")
        .eq("id", req.params.id)
        .eq("role", "assistant")
        .eq("assistant_conversations.user_id", req.chatId)
        .is("images_deleted_at", null)
        .maybeSingle();
      if (error) throw error;
      const file = row?.files?.[0];
      if (!file || !images.ownsPath(req.chatId, file.path)) return res.sendStatus(404);
      const { data, error: downloadError } = await files.download(file.path);
      if (downloadError || !data) return res.sendStatus(404);
      res.set("Cache-Control", "private, no-store");
      res.set("X-Content-Type-Options", "nosniff");
      return res.attachment(file.name).send(Buffer.from(await data.arrayBuffer()));
    } catch (error) {
      console.error("assistant file download error", { code: error?.code });
      return res.sendStatus(500);
    }
  });

  async function runCreateFileTool({ chatId, rawArgs }) {
    let generated;
    try {
      generated = await createAssistantFile(JSON.parse(rawArgs));
    } catch (error) {
      return {
        error: "file_failed",
        message: error instanceof SyntaxError ? "Не удалось разобрать данные файла." : error.message,
      };
    }

    const saved = await files.saveFile(chatId, generated.name, generated.buffer);
    if (!saved.ok) return { error: "file_failed", message: saved.error };
    return { ok: true, file: saved.file, fileText: files.blockFor({ ...saved.file, text: saved.text }) };
  }

  /* --- Скрепка: фото юзера в бакет --- */
  app.post("/api/assistant/upload", requireChatId, needDb, async (req, res) => {
    try {
      const mimeType = String(req.body?.mimeType || "");
      const data = String(req.body?.data || "");
      if (!/^image\/(png|jpe?g|webp)$/i.test(mimeType) || !data) {
        return res.status(400).json({ error: "Нужна картинка PNG, JPG или WEBP" });
      }
      if (data.length > 14_000_000) {
        return res.status(413).json({ error: "Фото больше 10 МБ" });
      }
      const path = await images.saveImage(req.chatId, data);
      if (!path) return res.status(500).json({ error: "Не удалось загрузить фото" });
      // Фронту — path (его шлём в чат) и подписанное превью
      const link = (await images.signPaths([path])).get(path);
      return res.json({ path, preview_url: link?.preview || null });
    } catch (error) {
      console.error("assistant upload route error", error);
      return res.status(500).json({ error: "Ошибка сервера" });
    }
  });

  /* --- Скрепка: документ или файл с кодом → текст для модели --- */
  app.post("/api/assistant/upload-file", requireChatId, needDb, async (req, res) => {
    try {
      const name = String(req.body?.name || "").trim();
      const data = String(req.body?.data || "").replace(/^data:.*?;base64,/i, "");
      if (!name || !data) return res.status(400).json({ error: "Нет файла" });
      if (data.length > 14_000_000) return res.status(413).json({ error: "Файл больше 10 МБ" });
      const result = await files.saveFile(req.chatId, name, Buffer.from(data, "base64"));
      if (!result.ok) return res.status(422).json({ error: result.error });
      return res.json({ file: result.file });
    } catch (error) {
      console.error("assistant upload-file error", error);
      return res.status(500).json({ error: "Ошибка сервера" });
    }
  });

  /**
   * Один ход переписки: проверки и лимиты → сообщение юзера → модель (+ generate_image)
   * → учёт единиц. Общий для сайта (SSE) и Telegram-бота (JSON).
   *   hooks.onOpen(conversationId, title) — проверки прошли, начинаем отвечать
   *   hooks.send(event, data) — события: delta, tool_start, image, file, tool_error, error, done
   *   hooks.signal — отмена (юзер закрыл вкладку)
   * Возвращает { error: { status, body } }, если отказали до начала ответа, иначе { ok: true }.
   */
  async function runChatTurn(
    { chatId, message, imagePaths = [], filePaths = [], conversationId = null, newConversation = null, username = null, requestId = randomUUID(), imageOptions, webSearch = false },
    { onOpen = () => {}, send = () => {}, signal = null, allowFiles = false, allowWebSearch = false } = {}
  ) {
    const startedAt = Date.now();
    const reject = (status, body) => ({ error: { status, body } });
    const isSearchTurn = webSearch === true && allowWebSearch === true && typeof searchWebForWeb === "function";

    if (!uuid.test(String(requestId))) return reject(400, { code: "INVALID_REQUEST_ID" });
    if (!message) return reject(400, { error: "Пустое сообщение", code: "EMPTY" });
    if (message.length > CFG.maxMessageChars) {
      return reject(400, { error: `Сообщение длиннее ${CFG.maxMessageChars} символов`, code: "TOO_LONG" });
    }
    if (webSearch === true && (imagePaths.length || filePaths.length)) {
      return reject(400, {
        code: "WEB_SEARCH_ATTACHMENTS",
        error: "Поиск в интернете работает без фото и файлов. Убери вложения или отправь без поиска.",
      });
    }
    if (imagePaths.length > MAX_IMAGES) {
      return reject(400, { error: `Не больше ${MAX_IMAGES} фото`, code: "TOO_MANY_IMAGES" });
    }
    if (filePaths.length > MAX_FILES) {
      return reject(400, { error: `Не больше ${MAX_FILES} файлов`, code: "TOO_MANY_FILES" });
    }
    if ([...imagePaths, ...filePaths].some((p) => !images.ownsPath(chatId, p))) {
      return reject(400, { error: "Фото не найдено", code: "BAD_IMAGE" });
    }
    if (!apiKey) return reject(500, { error: "LAOZHANG_API_KEY не настроен" });

    if (inFlight.has(chatId)) {
      return reject(429, { error: "Дождись ответа на прошлое сообщение", code: "BUSY" });
    }
    const last = lastRequestAt.get(chatId) || 0;
    if (Date.now() - last < CFG.minIntervalMs) {
      return reject(429, { error: "Слишком часто, подожди пару секунд", code: "RATE_LIMIT" });
    }
    lastRequestAt.set(chatId, Date.now());
    inFlight.add(chatId);

    let job;
    try {
      job = await beginRequest(chatId, requestId);
      if (job.busy) return reject(429, { error: "Дождись ответа на прошлое сообщение", code: "BUSY" });
      if (job.replayed) {
        onOpen();
        send("done", { ...job.result, replayed: true });
        return { ok: true };
      }
      if ((await spentTodayUsd(supabase)) >= CFG.dailyBudgetUsd) {
        return reject(503, {
          error: "Ассистент временно недоступен. Генерация на сайте и в боте работает.",
          code: "ASSISTANT_UNAVAILABLE",
        });
      }

      const user = await loadUser(chatId);
      if (!user) return reject(401, { error: "Пользователь не найден" });

      const state = computeState(user);
      if (state.blocked) {
        void logLimitHit(chatId, state.block_reason);
        return reject(403, {
          error: state.mode === "trial" ? "Пробный доступ закончился" : "Лимит исчерпан",
          code: "LIMIT_REACHED",
          limit_reason: state.block_reason,
          state,
        });
      }
      if (webSearch === true) {
        if (!isSearchTurn || !nanoWebSearchEnabled(chatId)) {
          return reject(403, { code: "WEB_SEARCH_DISABLED", error: "Поиск в интернете сейчас выключен. Отправь сообщение без поиска." });
        }
      }

      // Диалог: свой или новый (newConversation — доп. поля новой строки, напр. source)
      let title = null;
      if (conversationId) {
        const { data: conv, error } = await supabase
          .from("assistant_conversations")
          .select("id, title")
          .eq("id", conversationId)
          .eq("user_id", chatId)
          .maybeSingle();
        if (error) throw error;
        if (!conv) return reject(404, { error: "Диалог не найден" });
        title = conv.title;
      } else {
        title = message.slice(0, 40);
      }

      const loaded = (await Promise.all(filePaths.map(files.loadFile))).filter(Boolean);
      const userMessage = {
        role: "user", content: message,
        image_url: imagePaths.length ? imagePaths.join("\n") : null,
        files: loaded.length
          ? loaded.map(({ path, name, size, kind, truncated, chars }) => ({ path, name, size, kind, truncated, chars }))
          : null,
        files_text: loaded.length ? loaded.map(files.blockFor).join("\n\n") : null,
      };
      const unsupportedFile = !isSearchTurn && allowFiles && asksForUnsupportedFile(message);
      // На поисковом ходе история, вложения и user_facts в модель не идут; для допуска резервируем верхнюю границу блока источников
      const modelContext = isSearchTurn
        ? {
            messages: [
              { role: "system", content: searchSystemPrompt("я".repeat(SOURCES_MAX_TOKENS * 2)) },
              { role: "user", content: message },
            ],
            allowedRefs: new Set(),
          }
        : unsupportedFile
          ? null
          : await buildModelMessages(conversationId, userMessage, username || usernameOf(user));
      if (!isSearchTurn && allowFiles && modelContext) modelContext.messages[0].content += `\n\n${FILE_RULES}`;
      const budgetBefore = remainingBudget(user, state);
      const limitError = (reason, currentState) => ({
        code: "LIMIT_REACHED",
        error: "Оставшегося лимита не хватает на этот запрос.",
        limit_reason: reason,
        state: currentState,
      });
      const minimum = Math.min(MIN_COMPLETION_TOKENS, CFG.maxTokens);
      if (modelContext && completionTokenBudget(modelContext.messages, isSearchTurn ? false : allowFiles, budgetBefore.units) < minimum) {
        void logLimitHit(chatId, budgetBefore.reason);
        return reject(403, limitError(budgetBefore.reason, state));
      }
      if (isSearchTurn && !state.tier) {
        return reject(403, { code: "WEB_SEARCH_PAID_ONLY", error: "Поиск в интернете доступен на платных тарифах." });
      }
      onOpen();
      if (isSearchTurn) {
        return await runWebSearchTurn({
          chatId, message, user, userMessage, conversationId, title, newConversation,
          requestId, budgetBefore, job, signal, send, startedAt, minimum, limitError,
        });
      }
      let fullText = unsupportedFile ? UNSUPPORTED_FILE_REPLY : "";
      if (unsupportedFile) send("delta", { text: fullText });
      let tokensIn = 0;
      let tokensOut = 0;
      let budgetUsed = 0;
      let upstreamFailed = false;
      let attachmentMade = false;
      let generatedFile = null;
      let generatedImage = null;
      let imageFailed = false;
      let lastToolOutput = null;
      let textAfterTool = ""; // что модель написала после него

      try {
        // Модель может вызвать инструмент, потом дописать ответ — не больше 3 кругов
        for (let round = 0; modelContext && round < 3; round++) {
          const { messages, allowedRefs } = modelContext;
          const maxTokens = completionTokenBudget(messages, allowFiles,
            budgetBefore.units - budgetUsed);
          if (maxTokens < minimum) {
            void logLimitHit(chatId, budgetBefore.reason);
            const error = limitError(budgetBefore.reason, state);
            send("error", { ...error, message: error.error });
            send("done", { failed: true });
            return { ok: false };
          }
          const result = await streamCompletion({
            apiKey,
            messages,
            allowFiles,
            maxTokens,
            // Таймаут — на каждый вызов модели отдельно: генерация картинки между ними может идти минуты
            signal: AbortSignal.any([...(signal ? [signal] : []), AbortSignal.timeout(CFG.timeoutMs)]),
            onText: (chunk) => send("delta", { text: chunk }),
          });

          fullText += result.text;
          textAfterTool += result.text;
          if (result.usage) {
            const inputTokens = Number(result.usage.prompt_tokens) || 0;
            const outputTokens = Number(result.usage.completion_tokens) || 0;
            tokensIn += inputTokens;
            tokensOut += outputTokens;
            budgetUsed += inputTokens + outputTokens * CFG.outWeight;
          } else {
            tokensIn += estimateTokens(messages);
            tokensOut += estimateTokens(result.text + result.toolCalls.map((c) => c.arguments).join(""));
            budgetUsed += promptTokenBudget(messages, allowFiles) + maxTokens * CFG.outWeight;
          }

          if (!result.toolCalls.length) break;

          // Модель задала вопрос и тут же полезла генерить — не даём: ждём ответа юзера,
          // иначе спишем генерацию за картинку, которую никто не просил
          if (result.toolCalls[0]?.name === "generate_image" && result.text.includes("?")) {
            console.warn("assistant: tool call with a question in the same turn — skipped");
            break;
          }

          messages.push({
            role: "assistant",
            content: result.text || null,
            tool_calls: result.toolCalls.map((call, i) => ({
              id: call.id || `call_${round}_${i}`,
              type: "function",
              function: { name: call.name, arguments: call.arguments },
            })),
          });

          // Одно вложение за ход: лишние вызовы отклоняем
          for (const [i, call] of result.toolCalls.entries()) {
            let output = { error: "one_attachment_per_turn" };
            if (i === 0 && call.name === "generate_image") {
              const image = await runGenerateImageTool({ chatId, rawArgs: call.arguments, send, allowedRefs, job, signal, imageOptions });
              if (image.ok) {
                generatedImage = image.prepared;
                output = { ok: true, image_path: generatedImage.imagePath };
              } else {
                imageFailed = true;
                output = image;
              }
            } else if (i === 0 && allowFiles && call.name === "create_file") {
              const result = await runCreateFileTool({ chatId, rawArgs: call.arguments });
              if (result.ok) {
                generatedFile = result;
                job.cleanup.push(() => files.removePaths([result.file.path]));
                output = { ok: true };
              } else {
                output = result;
              }
            }
            if (output?.ok) attachmentMade = true;
            if (i === 0) {
              lastToolOutput = output;
              textAfterTool = "";
            }
            messages.push({
              role: "tool",
              tool_call_id: call.id || `call_${round}_${i}`,
              content: JSON.stringify(output),
            });
          }
          // Вложение готово — модель второй раз не зовём: карточка говорит сама за себя,
          // токены не тратим. Ошибка — даём модели объяснить юзеру, что случилось.
          if (attachmentMade) break;

          if (fullText && !fullText.endsWith("\n")) {
            fullText += "\n\n";
            send("delta", { text: "\n\n" });
          }
        }
      } catch (error) {
        upstreamFailed = true;
        console.error("assistant upstream error", { name: error?.name, status: error?.status });
      }

      // Генерация упала, а модель промолчала — объясняем сами по результату инструмента
      if (lastToolOutput && !lastToolOutput.ok && !textAfterTool.trim()) {
        const fallback = toolFallbackText(lastToolOutput);
        const glue = fullText && !fullText.endsWith("\n") ? "\n\n" : "";
        fullText += glue + fallback;
        send("delta", { text: glue + fallback });
      }

      const fail = (code, message) => {
        send("error", { code, message, image: Boolean(generatedImage) || code === "IMAGE_FAILED" });
        send("done", { failed: true });
        return { ok: false };
      };
      if (signal?.aborted) return fail("CANCELLED", "Ответ остановлен.");
      if (upstreamFailed) return fail("UPSTREAM", "Ответ прервался. Попробуй ещё раз.");
      if (imageFailed && !generatedImage) {
        return fail("IMAGE_FAILED", toolFallbackText(lastToolOutput));
      }
      if (!fullText.trim() && !attachmentMade) return fail("EMPTY_RESPONSE", "Ассистент вернул пустой ответ. Попробуй ещё раз.");

      const units = tokensIn + tokensOut * CFG.outWeight;
      const costUsd = Number(((tokensIn * CFG.priceIn + tokensOut * CFG.priceOut) / 1e6).toFixed(6));
      const fresh = await getUserByChatId(chatId);
      if (!fresh) return fail("SAVE", "Не удалось проверить баланс и сохранить ответ.");
      const freshState = computeState(fresh);
      const available = remainingBudget(fresh, freshState);
      if (units > 0 && (freshState.blocked || units > available.units)) {
        const reason = freshState.block_reason || available.reason;
        void logLimitHit(chatId, reason);
        const error = limitError(reason, freshState);
        send("error", { ...error, message: error.error });
        send("done", { failed: true });
        return { ok: false };
      }

      const usage = units > 0 ? usageUpdateFor(fresh, freshState.tier, units, Date.now()) : {};
      const responseMessage = {
        role: "assistant", content: fullText.trim(),
        result_model: CFG.model, elapsed_ms: Date.now() - startedAt,
        ...(generatedFile && { files: [generatedFile.file], files_text: generatedFile.fileText }),
        tokens_in: tokensIn, tokens_out: tokensOut, units, cost_usd: costUsd,
      };
      const messages = [userMessage];
      if (generatedImage) messages.push(generatedImage.row);
      messages.push(responseMessage);

      let saved;
      try {
        saved = await finishRequest(job, {
          conversationId, title, source: newConversation?.source, messages,
          imageCost: generatedImage ? 1 : 0,
          expected: Object.fromEntries(usageFields.map((key) => [key, fresh[key] ?? null])),
          usage, signal,
        });
      } catch (error) {
        console.error("assistant finish error", error?.code || error?.name);
        return fail(signal?.aborted ? "CANCELLED" : "SAVE", "Не удалось подтвердить сохранение. Повтори запрос, чтобы проверить результат.");
      }
      if (saved.error) return fail(saved.error, "Не удалось сохранить ответ. Проверь баланс и попробуй снова.");

      if (budget.day === mskToday()) budget.spent += costUsd;
      send("meta", { conversation_id: saved.conversation_id, title: saved.title });
      if (generatedImage) send("image", { ...generatedImage.image, id: saved.ids.tool, balance: saved.balance });
      if (generatedFile) {
        const { name, size, kind } = generatedFile.file;
        send("file", { name, size, kind, download_path: `/api/assistant/messages/${saved.ids.assistant}/file` });
      }
      const nextState = computeState({ ...fresh, ...usage });
      if (nextState.blocked && !freshState.blocked) void logLimitHit(chatId, nextState.block_reason);
      send("done", {
        ...saved, state: nextState, failed: false, text_saved: Boolean(fullText.trim()),
        model: CFG.model, elapsed_ms: Date.now() - startedAt,
      });
      return { ok: true };
    } finally {
      try {
        if (job) await releaseRequest(job);
      } catch (error) {
        console.error("assistant release error", error?.code);
      } finally {
        inFlight.delete(chatId);
      }
    }
  }

  /**
   * Поисковый ход на сайте: источники запрашиваются после всех допусков и до первого вызова модели.
   * Текст модели буферизуется целиком и уходит в SSE только после серверной проверки ссылок.
   * На сбое/пустой выдаче модель не зовём и юниты юзера не списываем — честно говорим об отсутствии источников.
   */
  async function runWebSearchTurn({
    chatId, message, user, userMessage, conversationId, title, newConversation,
    requestId, budgetBefore, job, signal, send, startedAt, minimum, limitError,
  }) {
    let preCreatedConvId = null;
    let wasNewConversation = false;
    const posInt = (v, fallback) => {
      const n = Number(v);
      return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
    };
    const sessionLimit = posInt(str("WEB_SEARCH_NANO_SESSION_LIMIT", "3"), 3);

    const cleanupEmptyConversation = async () => {
      if (preCreatedConvId === null) return;
      const id = preCreatedConvId;
      preCreatedConvId = null;
      try {
        await supabase.from("assistant_conversations").delete().eq("id", id).eq("user_id", String(chatId));
      } catch (e) {
        console.error("assistant precreated conversation cleanup failed", e?.code || e?.name);
      }
    };

    const failSearch = async (code, message, extra = {}) => {
      await cleanupEmptyConversation();
      send("error", { code, message, image: false, ...extra });
      send("done", { failed: true });
      return { ok: false };
    };

    try {
      if (signal?.aborted) return await failSearch("CANCELLED", "Ответ остановлен.");

      // Сессия поиска = диалог (conversation_id). Для нового чата создаём диалог до поиска,
      // чтобы счётчик 3/сессию жил на сервере и переживал перезагрузку страницы (?c=<id>).
      if (conversationId == null) {
        const nowIso = new Date().toISOString();
        const { data: createdConv, error: convError } = await supabase
          .from("assistant_conversations")
          .insert({
            user_id: String(chatId),
            title: title || message.slice(0, 40),
            source: newConversation?.source || "web",
            created_at: nowIso,
            updated_at: nowIso,
          })
          .select("id, title")
          .limit(1)
          .maybeSingle();
        if (convError || !createdConv?.id) {
          return await failSearch("SAVE", "Не удалось создать чат для поиска. Попробуй ещё раз.");
        }
        conversationId = Number(createdConv.id) || createdConv.id;
        title = createdConv.title || title;
        preCreatedConvId = conversationId;
        wasNewConversation = true;
      }
      send("meta", { conversation_id: conversationId, title });

      send("search_status", { status: "searching", text: "Ищу источники…" });

      let found;
      try {
        found = await searchWebForWeb({
          query: message,
          requestId,
          project: "nano-banana",
          userKey: `conv:${conversationId}`,
          subjectScope: "session",
          userLimit: sessionLimit,
          projectLimit: 0,
          globalLimit: 0,
          signal: signal || undefined,
        });
      } catch {
        found = { status: "unavailable", sources: [], reason: signal?.aborted ? "cancelled" : "adapter_error" };
      }

      if (signal?.aborted) return await failSearch("CANCELLED", "Ответ остановлен.");

      if (!found || found.status !== "ok" || !Array.isArray(found.sources) || !found.sources.length) {
        const status = typeof found?.status === "string" ? found.status : "unavailable";
        const noticeText = searchFailureText(status, found?.reason);
        let freshAccount = null;
        try {
          freshAccount = await getUserByChatId(chatId);
        } catch {
          freshAccount = null;
        }
        const account = freshAccount || user;
        const noticeMessage = {
          role: "assistant", content: noticeText, result_model: CFG.model,
          elapsed_ms: Date.now() - startedAt, tokens_in: 0, tokens_out: 0, units: 0, cost_usd: 0,
        };
        let saved;
        try {
          saved = await finishRequest(job, {
            conversationId, title, source: newConversation?.source,
            messages: [userMessage, noticeMessage], imageCost: 0,
            expected: Object.fromEntries(usageFields.map((key) => [key, account[key] ?? null])),
            usage: {}, signal,
          });
        } catch {
          return await failSearch(signal?.aborted ? "CANCELLED" : "SAVE",
            signal?.aborted ? "Ответ остановлен." : "Не удалось подтвердить сохранение. Повтори запрос.");
        }
        if (saved?.error) {
          return await failSearch(saved.error, saved.error === "CANCELLED" ? "Ответ остановлен." : "Не удалось сохранить ответ. Попробуй ещё раз.");
        }
        preCreatedConvId = null;
        send("meta", { conversation_id: saved.conversation_id, title: saved.title });
        send("delta", { text: noticeText });
        send("done", {
          ...saved, created: wasNewConversation, state: computeState(account), failed: false, text_saved: true,
          model: CFG.model, elapsed_ms: Date.now() - startedAt,
          web_search: true, search_status: status, sources: [],
        });
        return { ok: true };
      }

      const block = buildSourcesPromptBlock(found.sources, { maxTokens: SOURCES_MAX_TOKENS });
      const messages = [
        { role: "system", content: searchSystemPrompt(block.text) },
        { role: "user", content: message },
      ];
      const maxTokens = completionTokenBudget(messages, false, budgetBefore.units, null);
      if (maxTokens < minimum) {
        await cleanupEmptyConversation();
        void logLimitHit(chatId, budgetBefore.reason);
        const error = limitError(budgetBefore.reason, computeState(user));
        send("error", { ...error, message: error.error });
        send("done", { failed: true });
        return { ok: false };
      }

      let result;
      try {
        result = await streamCompletion({
          apiKey,
          messages,
          allowFiles: false,
          tools: null,
          maxTokens,
          signal: AbortSignal.any([...(signal ? [signal] : []), AbortSignal.timeout(CFG.timeoutMs)]),
          onText: () => {},
        });
      } catch (error) {
        if (signal?.aborted) return await failSearch("CANCELLED", "Ответ остановлен.");
        console.error("assistant web search model error", { name: error?.name, status: error?.status });
        return await failSearch("UPSTREAM", "Модель не смогла подготовить ответ по источникам. Попробуй ещё раз или отправь вопрос без поиска.");
      }

      let tokensIn = 0;
      let tokensOut = 0;
      if (result.usage) {
        tokensIn = Number(result.usage.prompt_tokens) || 0;
        tokensOut = Number(result.usage.completion_tokens) || 0;
      } else {
        tokensIn = estimateTokens(messages);
        tokensOut = estimateTokens(result.text || "");
      }
      const units = tokensIn + tokensOut * CFG.outWeight;
      const costUsd = Number(((tokensIn * CFG.priceIn + tokensOut * CFG.priceOut) / 1e6).toFixed(6));

      if (signal?.aborted) return await failSearch("CANCELLED", "Ответ остановлен.");
      const finalized = finalizeSearchAnswer(result.text, found.sources);
      if (!finalized.text.trim()) {
        return await failSearch("EMPTY_RESPONSE", "Ассистент вернул пустой ответ. Попробуй ещё раз.");
      }

      let fresh;
      try {
        fresh = await getUserByChatId(chatId);
      } catch {
        fresh = null;
      }
      if (!fresh) return await failSearch("SAVE", "Не удалось проверить баланс и сохранить ответ.");
      const freshState = computeState(fresh);
      const available = remainingBudget(fresh, freshState);
      if (units > 0 && (freshState.blocked || units > available.units)) {
        const reason = freshState.block_reason || available.reason;
        void logLimitHit(chatId, reason);
        send("error", { ...limitError(reason, freshState), message: limitError(reason, freshState).error });
        send("done", { failed: true });
        return { ok: false };
      }

      const usage = units > 0 ? usageUpdateFor(fresh, freshState.tier, units, Date.now()) : {};
      const responseMessage = {
        role: "assistant", content: finalized.text, result_model: CFG.model,
        elapsed_ms: Date.now() - startedAt, tokens_in: tokensIn, tokens_out: tokensOut, units, cost_usd: costUsd,
      };

      let saved;
      try {
        saved = await finishRequest(job, {
          conversationId, title, source: newConversation?.source,
          messages: [userMessage, responseMessage], imageCost: 0,
          expected: Object.fromEntries(usageFields.map((key) => [key, fresh[key] ?? null])),
          usage, signal,
        });
      } catch {
        return await failSearch(signal?.aborted ? "CANCELLED" : "SAVE",
          signal?.aborted ? "Ответ остановлен." : "Не удалось подтвердить сохранение. Повтори запрос, чтобы проверить результат.");
      }
      if (saved.error) {
        return await failSearch(saved.error, saved.error === "CANCELLED" ? "Ответ остановлен." : "Не удалось сохранить ответ. Проверь баланс и попробуй снова.");
      }

      preCreatedConvId = null;
      if (budget.day === mskToday()) budget.spent += costUsd;
      const nextState = computeState({ ...fresh, ...usage });
      if (nextState.blocked && !freshState.blocked) void logLimitHit(chatId, nextState.block_reason);
      send("meta", { conversation_id: saved.conversation_id, title: saved.title });
      send("delta", { text: finalized.text });
      send("done", {
        ...saved, created: wasNewConversation, state: nextState, failed: false, text_saved: Boolean(finalized.text.trim()),
        model: CFG.model, elapsed_ms: Date.now() - startedAt,
        web_search: true, search_status: "ok", sources: finalized.sources,
      });
      return { ok: true };
    } catch (error) {
      console.error("assistant web search turn error", { name: error?.name });
      if (signal?.aborted) return await failSearch("CANCELLED", "Ответ остановлен.");
      return await failSearch("SERVER", "Не получилось завершить поиск. Попробуй ещё раз или отправь вопрос без поиска.");
    }
  }

  app.post("/api/assistant/requests/:id/cancel", requireChatId, needDb, async (req, res) => {
    if (!uuid.test(req.params.id)) return res.sendStatus(400);
    const { error } = await supabase.rpc("assistant_cancel_request", { p_user: req.chatId, p_request: req.params.id });
    return res.sendStatus(error ? 503 : 204);
  });

  /* --- Чат на сайте: ответ стримом (SSE) --- */
  app.post("/api/assistant/chat", requireChatId, needDb, async (req, res) => {
    const imageOptions = parseAssistantImageOptions(req.body?.image_options);
    if (imageOptions === null) return res.status(400).json({ code: "INVALID_IMAGE_OPTIONS", error: "Выбери доступные модель и формат изображения." });
    const rawWebSearch = req.body?.web_search;
    if (rawWebSearch !== undefined && typeof rawWebSearch !== "boolean") {
      return res.status(400).json({ code: "INVALID_WEB_SEARCH", error: "Параметр web_search должен быть булевым." });
    }
    const webSearchRequested = rawWebSearch === true;
    const imagePaths = (Array.isArray(req.body?.image_paths) ? req.body.image_paths : [])
      .filter((p) => typeof p === "string" && p)
      .map(images.toPath);
    const filePaths = (Array.isArray(req.body?.file_paths) ? req.body.file_paths : []).filter(
      (p) => typeof p === "string" && p
    );
    if (webSearchRequested) {
      if (!nanoWebSearchEnabled(req.chatId) || typeof searchWebForWeb !== "function") {
        return res.status(403).json({ code: "WEB_SEARCH_DISABLED", error: "Поиск в интернете сейчас выключен. Отправь сообщение без поиска." });
      }
      if (imagePaths.length || filePaths.length ||
        (Array.isArray(req.body?.image_paths) && req.body.image_paths.length) ||
        (Array.isArray(req.body?.file_paths) && req.body.file_paths.length)) {
        return res.status(400).json({ code: "WEB_SEARCH_ATTACHMENTS", error: "Поиск в интернете работает без фото и файлов. Убери вложения или отправь без поиска." });
      }
    }
    let streamOpen = false;
    const send = (event, data) => {
      if (!streamOpen || res.writableEnded) return;
      res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    };
    // Юзер закрыл вкладку — обрываем запрос к модели
    const controller = new AbortController();
    res.on("close", () => {
      if (!res.writableFinished) controller.abort();
    });

    try {
      const result = await runChatTurn(
        {
          chatId: req.chatId,
          message: String(req.body?.message || "").trim(),
          imagePaths,
          filePaths,
          conversationId: Number(req.body?.conversation_id) || null,
          requestId: req.body?.request_id,
          imageOptions,
          webSearch: webSearchRequested,
        },
        {
          signal: controller.signal,
          allowFiles: true,
          allowWebSearch: webSearchRequested,
          send,
          onOpen: () => {
            res.status(200);
            res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
            res.setHeader("Cache-Control", "no-cache, no-transform");
            res.setHeader("Connection", "keep-alive");
            res.setHeader("X-Accel-Buffering", "no");
            res.flushHeaders();
            streamOpen = true;
          },
        }
      );
      if (result.error) return res.status(result.error.status).json(result.error.body);
      res.end();
    } catch (error) {
      console.error("assistant chat error", error);
      if (streamOpen) {
        send("error", { code: "SERVER", message: "Внутренняя ошибка, попробуй ещё раз" });
        res.end();
      } else if (!res.headersSent) {
        res.status(500).json({ error: "Внутренняя ошибка сервера" });
      }
    }
  });

  // Отдельный Telegram-бот (n8n): POST /api/assistant/telegram и /telegram/start — в assistant-telegram.js
  registerTelegramRoutes(app, {
    supabase,
    images,
    files,
    runChatTurn,
    loadUser,
    computeState,
    usernameOf,
    botSecret: CFG.botSecret,
    tierDays: CFG.tierDays,
  });
}

// Для локальных проверок без сети
export { streamCompletion as _streamCompletion, computeState as _computeState, usageUpdateFor as _usageUpdateFor };

import crypto from "node:crypto";
import https from "node:https";
import dotenv from "dotenv";
import express from "express";
import cors from "cors";
import cookieParser from "cookie-parser";
import { createClient } from "@supabase/supabase-js";
import sharp from "sharp";
import { installHttpStats } from "./http-stats.js";
import { registerDescribeRoutes } from "./describe.js";
import { registerSiteImageRequests } from "./site-image-requests.js";
import { NANO_BANANA_21, NANO_BANANA_3 } from "./assistant-image-options.js";
import {
  PLATEGA_PAYMENTS_TABLE,
  confirmedPaymentDetails,
  normalizePaymentId,
  paymentAttribution,
  paymentReturnUrl,
  startPaymentConversions,
} from "./payment-conversions.js";
import {
  registerAssistantRoutes,
  assistantTierGrant,
  assistantPlanLines,
} from "./assistant.js";
import { createWebSearch } from "./web-search.js";
import { registerWebSearchInternalRoute } from "./web-search-internal.js";


dotenv.config();

const app = express();
const PORT = Number(process.env.PORT || 3000);

const normalizeEnv = (value, fallback = "") => {
  const raw = (value ?? "").toString().trim();
  if (!raw) return fallback;
  return raw.replace(/^['"]|['"]$/g, "");
};

const FRONTEND_ORIGIN = normalizeEnv(
  process.env.FRONTEND_ORIGIN,
  "https://nanobananaa.ru"
);

const ALLOWED_ORIGINS = normalizeEnv(
  process.env.ALLOWED_ORIGINS,
  FRONTEND_ORIGIN
)
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

const FRONTEND_SUCCESS_REDIRECT =
  normalizeEnv(process.env.FRONTEND_SUCCESS_REDIRECT) || FRONTEND_ORIGIN;

const FRONTEND_ERROR_REDIRECT =
  normalizeEnv(process.env.FRONTEND_ERROR_REDIRECT) ||
  `${FRONTEND_ORIGIN}?auth_error=1`;

const POST_AUTH_REDIRECT_COOKIE = "post_auth_redirect";

const TELEGRAM_BOT_TOKEN = normalizeEnv(process.env.TELEGRAM_BOT_TOKEN);
const TELEGRAM_WIDGET_MAX_AGE_SECONDS = Number(
  process.env.TELEGRAM_WIDGET_MAX_AGE_SECONDS || 300
);
/** Chat id хелпер-аккаунта (или группы), куда слать отзывы с /feedback. */
const FEEDBACK_CHAT_ID = normalizeEnv(process.env.FEEDBACK_CHAT_ID);

const GOOGLE_CLIENT_ID = normalizeEnv(process.env.GOOGLE_CLIENT_ID);
const GOOGLE_CLIENT_SECRET = normalizeEnv(process.env.GOOGLE_CLIENT_SECRET);
/** Явный redirect URI из Google Cloud Console (если задан — используется вместо авто). */
const GOOGLE_REDIRECT_URI_ENV = normalizeEnv(process.env.GOOGLE_REDIRECT_URI);
const AUTH_SESSION_SECRET =
  normalizeEnv(process.env.AUTH_SESSION_SECRET) || TELEGRAM_BOT_TOKEN;

const COOKIE_DOMAIN = normalizeEnv(process.env.COOKIE_DOMAIN) || undefined;
const COOKIE_SECURE = String(process.env.COOKIE_SECURE || "true") === "true";
const COOKIE_SAMESITE = normalizeEnv(process.env.COOKIE_SAMESITE, "Lax");
const COOKIE_MAX_AGE_SECONDS = Number(
  process.env.COOKIE_MAX_AGE_SECONDS || 2592000
);

const SUPABASE_URL = normalizeEnv(process.env.SUPABASE_URL);
const SUPABASE_SERVICE_ROLE_KEY = normalizeEnv(
  process.env.SUPABASE_SERVICE_ROLE_KEY
);
const SUPABASE_USERS_TABLE = normalizeEnv(
  process.env.SUPABASE_USERS_TABLE,
  "users"
);
/** Имя колонки идентификатора пользователя; значения всегда строки (Telegram / Google `g…`). */
const SUPABASE_CHAT_ID_COLUMN = normalizeEnv(
  process.env.SUPABASE_CHAT_ID_COLUMN,
  "chat_id"
);
const SUPABASE_BALANCE_COLUMN = normalizeEnv(
  process.env.SUPABASE_BALANCE_COLUMN,
  "balance"
);
const SUPABASE_SOURCE_COLUMN = normalizeEnv(process.env.SUPABASE_SOURCE_COLUMN);
const SUPABASE_TOTAL_SUM_COLUMN = normalizeEnv(
  process.env.SUPABASE_TOTAL_SUM_COLUMN,
  "total_sum"
);
const SUPABASE_PRICES_TABLE = normalizeEnv(
  process.env.SUPABASE_PRICES_TABLE,
  "user_price"
);
const SUPABASE_PRICE_ID_COLUMN = normalizeEnv(
  process.env.SUPABASE_PRICE_ID_COLUMN,
  "id"
);
const SUPABASE_PRICE_NAME_COLUMN = normalizeEnv(
  process.env.SUPABASE_PRICE_NAME_COLUMN,
  "name"
);
const SUPABASE_PRICE_GENERATIONS_COLUMN = normalizeEnv(
  process.env.SUPABASE_PRICE_GENERATIONS_COLUMN,
  "generations"
);
const SUPABASE_PRICE_AMOUNT_COLUMN = normalizeEnv(
  process.env.SUPABASE_PRICE_AMOUNT_COLUMN,
  "price_rub"
);
/** Пакеты с `true` в этой колонке промокод не удешевляет. */
const SUPABASE_PRICE_PROMO_EXCLUDED_COLUMN = normalizeEnv(
  process.env.SUPABASE_PRICE_PROMO_EXCLUDED_COLUMN,
  "promo_excluded"
);
const SUPABASE_VERSION_COLUMN = normalizeEnv(
  process.env.SUPABASE_VERSION_COLUMN,
  "version"
);
const SUPABASE_PROMO_TABLE = normalizeEnv(
  process.env.SUPABASE_PROMO_TABLE,
  "promo_codes"
);
/**
 * Тип промокода — только метка канала: пилюлей на сайте светится `web`,
 * но ввести руками и применить можно любой живой код (`web`, `bot`, `partner`).
 */
const PROMO_SITE_TYPE = "web";
const AUTO_CREATE_USER =
  String(process.env.AUTO_CREATE_USER || "true") === "true";

const normalizeLaozhangPath = (value) => {
  const raw = normalizeEnv(value);
  if (!raw) return "";
  const fromUrl = raw.match(/^https?:\/\/[^/]+(\/.*)$/i)?.[1] || raw;
  const withLeadingSlash = fromUrl.startsWith("/") ? fromUrl : `/${fromUrl}`;
  return withLeadingSlash.replace("/v1/beta/", "/v1beta/");
};

const normalizeLaozhangHost = (value) =>
  normalizeEnv(value)
    .replace(/^https?:\/\//i, "")
    .replace(/\/+$/, "");

/**
 * `LAOZHANG_URL` — полный URL GPT Images (например `https://api.laozhang.ai/v1/images/generations`).
 * Хост оттуда же используется для относительного `LAOZHANG_GEMINI_MODEL`.
 */
function resolveLaozhangImagesEnv() {
  const raw = normalizeEnv(process.env.LAOZHANG_URL);
  if (!raw) return { imagesFullUrl: "", primaryHost: "" };

  if (/^https?:\/\//i.test(raw)) {
    try {
      const u = new URL(raw);
      const path = (u.pathname || "").replace(/\/+$/, "") || "";
      const origin = u.origin;
      let imagesFullUrl = path ? `${origin}${path}` : origin;
      imagesFullUrl = imagesFullUrl.replace(/\/v1\/beta\//gi, "/v1beta/");
      return {
        imagesFullUrl,
        primaryHost: u.hostname || "",
      };
    } catch {
      return { imagesFullUrl: "", primaryHost: "" };
    }
  }

  return { imagesFullUrl: "", primaryHost: "" };
}

const { imagesFullUrl: LAOZHANG_IMAGES_URL, primaryHost: LAOZHANG_PRIMARY_HOST } =
  resolveLaozhangImagesEnv();

const LAOZHANG_API_KEY = normalizeEnv(process.env.LAOZHANG_API_KEY);
const LAOZHANG_AUTH_MODE = normalizeEnv(
  process.env.LAOZHANG_AUTH_MODE,
  "bearer"
).toLowerCase();

/** Шаг 1 каскада: flare-модель GPT Images (Laozhang). Только она умеет прозрачный фон. Env `GPT_MODEL`. */
const GPT_MODEL = normalizeEnv(
  process.env.GPT_MODEL,
  "gpt-image-2.5-flare-vip"
);

/**
 * Шаг 2: обычная gpt-image-2 — запасная для flare, если та лежит.
 * Прозрачный фон не умеет, поэтому для него не подключается. Env `GPT_FALLBACK_MODEL`; пусто — шаг выключен.
 */
const GPT_FALLBACK_MODEL = normalizeEnv(
  process.env.GPT_FALLBACK_MODEL ?? "gpt-image-2",
  ""
);

/** Шаг 3 (запасной, кроме прозрачного фона): Gemini `generateContent` — путь на хосте или полный URL. Env `LAOZHANG_GEMINI_MODEL`. */
const LAOZHANG_GEMINI_MODEL = normalizeEnv(
  process.env.LAOZHANG_GEMINI_MODEL,
  "/v1beta/models/gemini-nano-banana-2.1:generateContent"
);
const nanoBananaUrl = model => `https://api.laozhang.ai/v1beta/models/${model}:generateContent`;

function resolveLaozhangAbsoluteUrl(host, pathOrFullUrl) {
  const raw = normalizeEnv(pathOrFullUrl);
  if (!raw) return "";
  const normalizedFull = raw.replace("/v1/beta/", "/v1beta/");
  if (/^https?:\/\//i.test(normalizedFull)) return normalizedFull;
  const h = normalizeLaozhangHost(host);
  if (!h) return "";
  const path = normalizeLaozhangPath(normalizedFull);
  return path ? `https://${h}${path}` : "";
}

const PAYMENT_PROVIDER_URL =
  normalizeEnv(process.env.PAYMENT_PROVIDER_URL) ||
  "https://app.platega.io/transaction/process";
const PAYMENT_PROVIDER_API_KEY = normalizeEnv(
  process.env.PAYMENT_PROVIDER_API_KEY
);
const PAYMENT_PROVIDER_MERCHANT_ID = normalizeEnv(
  process.env.PAYMENT_PROVIDER_MERCHANT_ID
);
const PAYMENT_PROVIDER_SECRET = normalizeEnv(
  process.env.PAYMENT_PROVIDER_SECRET
);
const PAYMENT_PROVIDER_MERCHANT_HEADER = normalizeEnv(
  process.env.PAYMENT_PROVIDER_MERCHANT_HEADER,
  "X-MerchantId"
);
const PAYMENT_PROVIDER_SECRET_HEADER = normalizeEnv(
  process.env.PAYMENT_PROVIDER_SECRET_HEADER,
  "X-Secret"
);
const PAYMENT_PROVIDER_AUTH_MODE = (
  normalizeEnv(process.env.PAYMENT_PROVIDER_AUTH_MODE, "none") || "none"
).toLowerCase();
const PAYMENT_PROVIDER_KEY_HEADER = normalizeEnv(
  process.env.PAYMENT_PROVIDER_KEY_HEADER,
  "x-api-key"
);
const PAYMENT_METHOD = Number(process.env.PAYMENT_METHOD || 2);
const PAYMENT_RETURN_URL =
  normalizeEnv(process.env.PAYMENT_RETURN_URL) || FRONTEND_ORIGIN;
const PAYMENT_FAILED_RETURN_URL =
  normalizeEnv(process.env.PAYMENT_FAILED_RETURN_URL) || PAYMENT_RETURN_URL;
const PAYMENT_CURRENCY = normalizeEnv(process.env.PAYMENT_CURRENCY, "RUB");
const METRIKA_OFFLINE_TOKEN = normalizeEnv(process.env.METRIKA_OFFLINE_TOKEN);
const WEBHOOK_SECRET = normalizeEnv(process.env.PAYMENT_WEBHOOK_SECRET);
const WEBHOOK_SECRET_HEADER = normalizeEnv(
  process.env.PAYMENT_WEBHOOK_SECRET_HEADER,
  "x-webhook-secret"
);


/** Wan 2.7 (laozhang) видео: см. https://docs.laozhang.ai/en/api-capabilities/wan-video-generation */
// Нужен токен группы "Wan" — обычный ключ вернёт "Current group ... has no available channels".
const WAN_API_KEY = normalizeEnv(process.env.LAOZHANG_WAN_API_KEY);
const WAN_BASE_URL = normalizeEnv(
  process.env.LAOZHANG_BASE_URL,
  "https://api.laozhang.ai"
);
const WAN_I2V_MODEL = "wan2.7-i2v";
const WAN_RESOLUTION = "720P";
/** Приватный бакет Supabase Storage под фото для видео; Wan получает подписанную ссылку. */
const VIDEO_INPUTS_BUCKET = normalizeEnv(
  process.env.SUPABASE_VIDEO_BUCKET,
  "video-inputs"
);
const VIDEO_INPUT_URL_TTL_SECONDS = 60 * 60;

/** @type {Map<string, { chatId: string, cost: number, createdAt: number, inputPath: string }>} */
const videoJobMetaByTaskId = new Map();
/** @type {Map<string, { videoUrl: string, balance: number }>} */
const videoJobResultByTaskId = new Map();

if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
  console.warn(
    "SUPABASE_URL или SUPABASE_SERVICE_ROLE_KEY не задан. Проверка юзера отключится."
  );
}

const supabase =
  SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY
    ? createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
        auth: { persistSession: false },
      })
    : null;

app.set("trust proxy", 1);
// Закрытый маршрут поиска для n8n: строго до глобального CORS и JSON-парсера 40 МБ, без CORS-заголовков
const webSearch = createWebSearch({ supabase });
registerWebSearchInternalRoute(app, { searchWeb: webSearch });

const httpStats = installHttpStats(app, { supabase, token: normalizeEnv(process.env.HTTP_STATS_TOKEN) });
app.use((req, res, next) => {
  const origin = req.get("Origin");
  if (!origin || ALLOWED_ORIGINS.includes(origin)) return next();

  console.warn("CORS origin rejected", {
    origin: origin.slice(0, 256),
    method: req.method,
    path: req.path,
    status: 403,
  });
  res.vary("Origin");
  return res.status(403).json({ error: "Origin is not allowed by CORS" });
});
app.use(cors({ origin: true, credentials: true }));
app.use(cookieParser());
app.use(express.json({ limit: "40mb" }));
app.use(express.urlencoded({ extended: true }));
app.use((error, req, res, next) => {
  if (error.type !== "request.aborted") return next(error);

  console.warn("Request body aborted", {
    method: req.method,
    path: req.path,
    received_bytes: error.received,
    expected_bytes: error.expected,
  });
  if (!req.destroyed && !res.destroyed && !res.headersSent) {
    return res.status(400).json({ error: "Request aborted" });
  }
});

function signTelegramDataCheck(dataObj, botToken) {
  /** Только поля, которые подписывает Telegram Login Widget. */
  const telegramKeys = new Set([
    "id",
    "first_name",
    "last_name",
    "username",
    "photo_url",
    "auth_date",
  ]);

  const sortedPairs = Object.keys(dataObj)
    .filter(
      (k) =>
        telegramKeys.has(k) &&
        dataObj[k] !== undefined &&
        dataObj[k] !== null &&
        String(dataObj[k]).length > 0
    )
    .sort()
    .map((k) => `${k}=${dataObj[k]}`);

  const dataCheckString = sortedPairs.join("\n");
  const secretKey = crypto.createHash("sha256").update(botToken).digest();

  return crypto
    .createHmac("sha256", secretKey)
    .update(dataCheckString)
    .digest("hex");
}

function isTelegramAuthDataValid(query) {
  if (!TELEGRAM_BOT_TOKEN) {
    return { valid: false, reason: "bot token not configured" };
  }

  if (!query.hash) {
    return { valid: false, reason: "no hash" };
  }

  const expectedHash = signTelegramDataCheck(query, TELEGRAM_BOT_TOKEN);
  if (expectedHash !== query.hash) {
    return { valid: false, reason: "hash mismatch" };
  }

  const authDate = Number(query.auth_date || 0);
  if (!authDate) {
    return { valid: false, reason: "no auth_date" };
  }

  const ageSeconds = Math.floor(Date.now() / 1000) - authDate;
  if (ageSeconds > TELEGRAM_WIDGET_MAX_AGE_SECONDS) {
    return { valid: false, reason: "auth_date expired" };
  }

  return { valid: true };
}

function setChatCookies(req, res, chatId) {
  const isLocalHost =
    req.hostname === "127.0.0.1" || req.hostname === "localhost";

  const common = {
    secure: isLocalHost ? false : COOKIE_SECURE,
    sameSite: isLocalHost ? "Lax" : COOKIE_SAMESITE,
    domain: COOKIE_DOMAIN,
    maxAge: COOKIE_MAX_AGE_SECONDS * 1000,
    path: "/",
  };

  // Только подписанный токен: голый chat_id в куке подделывается кем угодно.
  const token = createSessionToken(chatId);
  if (token) res.cookie("tg_session", token, { ...common, httpOnly: true });
}

function createSessionToken(chatId) {
  if (!AUTH_SESSION_SECRET) return "";
  const exp =
    Math.floor(Date.now() / 1000) + Math.max(COOKIE_MAX_AGE_SECONDS, 3600);
  const base = `${chatId}.${exp}`;
  const sig = crypto
    .createHmac("sha256", AUTH_SESSION_SECRET)
    .update(base)
    .digest("hex");
  return `${base}.${sig}`;
}

function getBackendPublicUrl(req) {
  const fromEnv = normalizeEnv(process.env.BACKEND_PUBLIC_URL).replace(/\/$/, "");
  if (fromEnv) return fromEnv;

  const railway = normalizeEnv(process.env.RAILWAY_PUBLIC_DOMAIN);
  if (railway) return `https://${railway}`;

  const proto = String(req.get("x-forwarded-proto") || req.protocol || "https");
  const host = String(req.get("host") || "");
  if (host) return `${proto}://${host}`;

  return "";
}

function resolveGoogleRedirectUri(req) {
  if (GOOGLE_REDIRECT_URI_ENV) return GOOGLE_REDIRECT_URI_ENV;
  const base = getBackendPublicUrl(req);
  return base ? `${base}/auth/google/callback` : "";
}

function verifySessionToken(tokenValue) {
  if (!AUTH_SESSION_SECRET || !tokenValue) return null;

  const token = String(tokenValue || "").trim();
  const [chatIdRaw, expRaw, sigRaw] = token.split(".");

  if (!chatIdRaw || !expRaw || !sigRaw) return null;

  const exp = Number(expRaw);
  if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) {
    return null;
  }

  const base = `${chatIdRaw}.${expRaw}`;
  const expectedSig = crypto
    .createHmac("sha256", AUTH_SESSION_SECRET)
    .update(base)
    .digest("hex");

  const expectedBuf = Buffer.from(expectedSig, "hex");
  const sigBuf = Buffer.from(String(sigRaw), "hex");

  if (expectedBuf.length !== sigBuf.length) return null;
  if (!crypto.timingSafeEqual(expectedBuf, sigBuf)) return null;

  return String(chatIdRaw);
}

function isAllowedFrontendOrigin(origin) {
  return ALLOWED_ORIGINS.includes(String(origin || "").replace(/\/$/, ""));
}

function normalizeFrontendRedirectTarget(value) {
  const raw = normalizeEnv(value);
  if (!raw) return null;

  // Relative path like "/feedback.html"
  if (raw.startsWith("/")) {
    return raw;
  }

  // Absolute URL — only from ALLOWED_ORIGINS (local + prod)
  try {
    const target = new URL(raw);
    if (!isAllowedFrontendOrigin(target.origin)) return null;
    return `${target.origin}${target.pathname}${target.search}${target.hash}`;
  } catch {
    return null;
  }
}

function buildSuccessRedirectUrlWithOverride(chatId, redirectOverride) {
  const token = createSessionToken(chatId);
  const normalized = normalizeFrontendRedirectTarget(redirectOverride);

  let baseRedirect = FRONTEND_SUCCESS_REDIRECT;
  if (normalized) {
    baseRedirect = normalized.startsWith("/")
      ? new URL(normalized, FRONTEND_ORIGIN).toString()
      : normalized;
  }

  if (!token) return baseRedirect;

  try {
    const target = new URL(baseRedirect);
    target.searchParams.set("session", token);
    return target.toString();
  } catch {
    const glue = baseRedirect.includes("?") ? "&" : "?";
    return `${baseRedirect}${glue}session=${encodeURIComponent(token)}`;
  }
}

function resolvePostAuthRedirect(req) {
  const fromQuery = normalizeFrontendRedirectTarget(req.query?.redirect);
  if (fromQuery) return fromQuery;

  const fromCookie = normalizeFrontendRedirectTarget(req.cookies?.[POST_AUTH_REDIRECT_COOKIE]);
  if (fromCookie) return fromCookie;

  return null;
}

async function getUserByChatId(chatId) {
  if (!supabase) return null;

  const { data, error } = await supabase
    .from(SUPABASE_USERS_TABLE)
    .select("*")
    .eq(SUPABASE_CHAT_ID_COLUMN, String(chatId))
    .maybeSingle();

  if (error) throw error;
  return data || null;
}

/**
 * Имя для обращения в ИИ-ассистенте: сохраняем при входе (Telegram — first_name,
 * Google — given_name). Без колонки display_name (не прогнана миграция) — тихо пропускаем,
 * вход от этого не ломается.
 */
function saveDisplayName(chatId, name) {
  const clean = String(name || "").trim().slice(0, 64);
  if (!supabase || !clean) return;
  supabase
    .from(SUPABASE_USERS_TABLE)
    .update({ display_name: clean })
    .eq(SUPABASE_CHAT_ID_COLUMN, String(chatId))
    .then(({ error }) => {
      if (error && !/display_name/.test(String(error.message))) {
        console.error("save display_name error", error);
      }
    });
}

async function createUserIfMissing(chatId) {
  if (!supabase) return null;

  const insertPayload = {
    [SUPABASE_CHAT_ID_COLUMN]: String(chatId),
    [SUPABASE_BALANCE_COLUMN]: 1,
    // balance_free и version — колонки, общие с ботом; FREE-режима больше нет
    balance_free: 0,
    [SUPABASE_TOTAL_SUM_COLUMN]: 0,
    [SUPABASE_VERSION_COLUMN]: "PRO",
    format_photo: "auto",
    type_photo: "4K",
    select_type: "photo",
    status: "null",
    style_photo: "empty",
  };

  const { data, error } = await supabase
    .from(SUPABASE_USERS_TABLE)
    .insert(insertPayload)
    .select("*")
    .single();

  if (error) throw error;
  return data;
}

const BALANCE_CAS_MAX_ATTEMPTS = 6;

/**
 * Атомарно списывает `cost` с баланса через compare-and-swap (UPDATE ... WHERE
 * balanceColumn = <прочитанное значение>) с ретраями при конфликте.
 * Без этого при параллельных запросах все они читают один и тот же баланс,
 * все проходят проверку "хватает ли" и все списывают независимо — баланс
 * может улететь в минус, а провайдер уже реально оплачен за каждую генерацию.
 */
async function reserveBalance(chatId, balanceColumn, cost) {
  if (!supabase) return { ok: true, balance: null };

  let known = null;
  for (let attempt = 0; attempt < BALANCE_CAS_MAX_ATTEMPTS; attempt++) {
    if (known == null) {
      const user = await getUserByChatId(chatId);
      const raw = Number(user?.[balanceColumn]);
      known = Number.isFinite(raw) ? raw : 0;
    }

    if (known < cost) {
      return { ok: false, balance: known };
    }

    const next = known - cost;
    const { data, error } = await supabase
      .from(SUPABASE_USERS_TABLE)
      .update({ [balanceColumn]: next })
      .eq(SUPABASE_CHAT_ID_COLUMN, chatId)
      .eq(balanceColumn, known)
      .select(balanceColumn);

    if (error) throw error;

    if (Array.isArray(data) && data.length > 0) {
      return { ok: true, balance: next };
    }

    // Кто-то параллельно уже изменил баланс — перечитываем и пробуем снова.
    known = null;
  }

  console.error("reserveBalance: CAS conflict exceeded retries", {
    chatId,
    balanceColumn,
    cost,
  });
  return { ok: false, balance: known ?? 0 };
}

/** Возврат ранее списанного `cost` (напр. при неудачной генерации). Тоже CAS. */
async function refundBalance(chatId, balanceColumn, cost) {
  if (!supabase || cost <= 0) return null;

  let known = null;
  for (let attempt = 0; attempt < BALANCE_CAS_MAX_ATTEMPTS; attempt++) {
    if (known == null) {
      const user = await getUserByChatId(chatId);
      const raw = Number(user?.[balanceColumn]);
      known = Number.isFinite(raw) ? raw : 0;
    }

    const next = known + cost;
    const { data, error } = await supabase
      .from(SUPABASE_USERS_TABLE)
      .update({ [balanceColumn]: next })
      .eq(SUPABASE_CHAT_ID_COLUMN, chatId)
      .eq(balanceColumn, known)
      .select(balanceColumn);

    if (error) throw error;

    if (Array.isArray(data) && data.length > 0) {
      return next;
    }

    known = null;
  }

  console.error("refundBalance: CAS conflict exceeded retries — manual fix needed", {
    chatId,
    balanceColumn,
    cost,
  });
  return null;
}

async function getPricingPlanById(planId, tableName = SUPABASE_PRICES_TABLE) {
  if (!supabase) return null;

  const { data, error } = await supabase
    .from(tableName)
    .select("*")
    .eq(SUPABASE_PRICE_ID_COLUMN, planId)
    .maybeSingle();

  if (error) throw error;
  return data || null;
}

async function getPricingPlans(tableName = SUPABASE_PRICES_TABLE) {
  if (!supabase) return [];

  const { data, error } = await supabase
    .from(tableName)
    .select("*")
    .order(SUPABASE_PRICE_ID_COLUMN, { ascending: true });

  if (error) throw error;
  return Array.isArray(data) ? data : [];
}

function mapPlanForFrontend(plan) {
  const tier = plan?.assistant_tier || null;
  const assistantLines = assistantPlanLines(tier);
  return {
    id: plan?.[SUPABASE_PRICE_ID_COLUMN],
    name: plan?.[SUPABASE_PRICE_NAME_COLUMN],
    generations: Number(plan?.[SUPABASE_PRICE_GENERATIONS_COLUMN] || 0),
    price_rub: Number(plan?.[SUPABASE_PRICE_AMOUNT_COLUMN] || 0),
    promo_excluded: isPlanPromoExcluded(plan),
    // Строки для модалки оплаты и текст для промпта и старых клиентов.
    assistant_tier: tier,
    assistant_lines: assistantLines,
    assistant_text: assistantLines.join(" · "),
  };
}

/** Колонки может не быть (старая база) — тогда скидка действует как обычно. */
function isPlanPromoExcluded(plan) {
  return plan?.[SUPABASE_PRICE_PROMO_EXCLUDED_COLUMN] === true;
}

function normalizePromoCode(value) {
  return String(value || "")
    .trim()
    .toUpperCase();
}

/** Код живой, если текущий момент внутри окна (границы необязательны). */
function isPromoLive(promo, now = Date.now()) {
  if (!promo) return false;

  const startsAt = promo.starts_at ? Date.parse(promo.starts_at) : null;
  const endsAt = promo.ends_at ? Date.parse(promo.ends_at) : null;

  if (Number.isFinite(startsAt) && now < startsAt) return false;
  if (Number.isFinite(endsAt) && now >= endsAt) return false;

  return true;
}

function mapPromoForFrontend(promo) {
  return {
    code: normalizePromoCode(promo?.code),
    title: promo?.title || "",
    percent: Number(promo?.percent || 0),
    type: String(promo?.type || PROMO_SITE_TYPE),
    endsAt: promo?.ends_at || null,
  };
}

/**
 * Итоговая цена со скидкой. Тот же расчёт повторён на фронте
 * (`applyPromoDiscount` в assets/js/index.js) — держать формулы одинаковыми,
 * иначе показанная сумма разойдётся с той, что уходит провайдеру.
 */
function applyPromoDiscount(amount, percent) {
  const base = Number(amount || 0);
  const off = Number(percent || 0);

  if (!Number.isFinite(base) || base <= 0) return 0;
  if (!Number.isFinite(off) || off <= 0) return base;

  return Math.max(1, Math.round((base * (100 - Math.min(off, 100))) / 100));
}

async function getPromoByCode(code) {
  if (!supabase) return null;

  const normalized = normalizePromoCode(code);
  if (!normalized) return null;

  const { data, error } = await supabase
    .from(SUPABASE_PROMO_TABLE)
    .select("*")
    .ilike("code", normalized)
    .limit(1);

  if (error) throw error;

  const promo = Array.isArray(data) ? data[0] : null;
  return promo && normalizePromoCode(promo.code) === normalized ? promo : null;
}

/** Активный код для пилюли на сайте: только `web`, ближайший по окончанию. */
async function getActiveSitePromo() {
  if (!supabase) return null;

  const { data, error } = await supabase
    .from(SUPABASE_PROMO_TABLE)
    .select("*")
    .eq("type", PROMO_SITE_TYPE)
    .order("ends_at", { ascending: true, nullsFirst: false })
    .limit(10);

  if (error) throw error;

  const rows = Array.isArray(data) ? data : [];
  return rows.find((promo) => isPromoLive(promo)) || null;
}

/**
 * Проверка кода перед применением на сайте. Тип не ограничивает: любой живой
 * код проходит, где бы его ни раздали.
 * Возвращает `{ promo }` либо `{ reason }` — причину отказа.
 */
async function resolvePromoForSite(code) {
  const normalized = normalizePromoCode(code);
  if (!normalized) return { reason: "empty" };

  const promo = await getPromoByCode(normalized);
  if (!promo) return { reason: "not_found" };
  if (!isPromoLive(promo)) return { reason: "expired" };

  return { promo };
}

/**
 * Разбор payload платежа: у новых покупок префикс nb2:<uuid>: перед прежними полями.
 * Старые покупки содержат `${chatId}-${planId}` либо `${chatId}-${planId}-p${percent}`
 * при оплате с промокодом. Суффикс необязателен — платежи, созданные до промокодов,
 * разбираются по-старому.
 * И user id, и id тарифа в БД — строки (Telegram: цифры, Google: `g…`, тариф: число или uuid).
 */
function parseWebhookPayload(payloadValue) {
  let raw = String(payloadValue || "").trim();
  if (!raw) return null;

  let checkoutReference = null;
  if (raw.startsWith("nb2:")) {
    const marker = /^nb2:([^:]+):(.+)$/.exec(raw);
    checkoutReference = normalizePaymentId(marker?.[1]);
    if (!checkoutReference) return null;
    raw = marker[2];
  }

  let discountPercent = 0;

  const tailDash = raw.lastIndexOf("-");
  const tail = tailDash > 0 ? raw.slice(tailDash + 1) : "";
  if (/^p\d{1,3}$/.test(tail)) {
    discountPercent = Number(tail.slice(1));
    raw = raw.slice(0, tailDash);
  }

  const lastDash = raw.lastIndexOf("-");
  if (lastDash <= 0) return null;

  const chatId = raw.slice(0, lastDash).trim();
  const planId = raw.slice(lastDash + 1).trim();

  if (!chatId || !planId) {
    return null;
  }

  return {
    chatId,
    planId,
    discountPercent,
    checkoutReference,
  };
}

function buildLaozhangUpstreamCandidates(upstreamFullUrl) {
  if (!upstreamFullUrl) return [];
  return [upstreamFullUrl];
}

function buildLaozhangRequest(url, options = {}) {
  const apiKey = options.apiKey ?? LAOZHANG_API_KEY;
  const authMode = (
    options.authMode ?? LAOZHANG_AUTH_MODE
  ).toLowerCase();
  const headers = { "Content-Type": "application/json" };
  let requestUrl = url;

  if (authMode === "query") {
    const glue = requestUrl.includes("?") ? "&" : "?";
    requestUrl = `${requestUrl}${glue}key=${encodeURIComponent(apiKey)}`;
  } else {
    headers.Authorization = `Bearer ${apiKey}`;
  }

  return { requestUrl, headers };
}

function parseJsonOrRaw(rawText) {
  try {
    return rawText ? JSON.parse(rawText) : {};
  } catch {
    return { raw: rawText };
  }
}

function resolvePaymentProviderHeaders() {
  const providerHeaders = {
    "Content-Type": "application/json",
  };

  if (PAYMENT_PROVIDER_MERCHANT_ID) {
    providerHeaders[PAYMENT_PROVIDER_MERCHANT_HEADER] =
      PAYMENT_PROVIDER_MERCHANT_ID;
  }

  if (PAYMENT_PROVIDER_SECRET) {
    providerHeaders[PAYMENT_PROVIDER_SECRET_HEADER] = PAYMENT_PROVIDER_SECRET;
  }

  if (PAYMENT_PROVIDER_API_KEY) {
    if (PAYMENT_PROVIDER_AUTH_MODE === "bearer") {
      providerHeaders.Authorization = `Bearer ${PAYMENT_PROVIDER_API_KEY}`;
    } else if (PAYMENT_PROVIDER_AUTH_MODE === "header") {
      providerHeaders[PAYMENT_PROVIDER_KEY_HEADER] = PAYMENT_PROVIDER_API_KEY;
    }
  }

  return providerHeaders;
}

function resolvePaymentUrl(raw) {
  return (
    raw?.paymentUrl ||
    raw?.payment_url ||
    raw?.url ||
    raw?.redirect ||
    raw?.redirectUrl ||
    raw?.redirect_url ||
    raw?.link ||
    raw?.data?.payment_url ||
    raw?.data?.url ||
    null
  );
}

function verifyPlategaWebhook(req) {
  if (WEBHOOK_SECRET && req.get(WEBHOOK_SECRET_HEADER) === WEBHOOK_SECRET) return true;
  return Boolean(PAYMENT_PROVIDER_MERCHANT_ID && PAYMENT_PROVIDER_SECRET &&
    req.get("X-MerchantId") === PAYMENT_PROVIDER_MERCHANT_ID &&
    req.get("X-Secret") === PAYMENT_PROVIDER_SECRET);
}

async function saveCreatedPayment(raw, chatId, reference, attribution) {
  const transactionId = normalizePaymentId(raw?.transactionId ?? raw?.data?.transactionId ?? raw?.id);
  if (!transactionId) return;
  try {
    const { error } = await supabase.from(PLATEGA_PAYMENTS_TABLE).upsert({
      transaction_id: transactionId,
      chat_id: chatId,
      return_ref: reference,
      checkout_verified: true,
      ...paymentAttribution(attribution),
    }, { onConflict: "transaction_id", defaultToNull: false })
      .abortSignal(AbortSignal.timeout(1500));
    if (error) console.error("Could not save Platega payment context", error.code || "database_error");
  } catch {
    console.error("Could not save Platega payment context");
  }
}

function resolveChatIdFromRequest(req) {
  const authHeader = String(req.headers.authorization || "");
  const token = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : "";

  const chatIdFromToken = verifySessionToken(token);
  if (chatIdFromToken) return String(chatIdFromToken);

  const chatIdFromCookie = verifySessionToken(req.cookies?.tg_session);
  if (chatIdFromCookie) return String(chatIdFromCookie);

  return "";
}

function requireChatId(req, res, next) {
  const chatId = resolveChatIdFromRequest(req);
  if (!chatId) {
    return res.status(401).json({
      error: "Не авторизован. Войдите через Telegram или Google.",
    });
  }

  req.chatId = String(chatId);
  next();
}

function extractPromptText(body = {}) {
  const directCandidates = [
    body?.prompt,
    body?.text,
    body?.input,
    body?.contents?.[0]?.parts
      ?.map((p) => p?.text)
      .filter(Boolean)
      .join(" "),
  ].filter((value) => typeof value === "string" && value.trim());

  return directCandidates[0] || "";
}

function extractInlineImagesFromRequestBody(body = {}) {
  /** @type {{ mimeType: string, data: string }[]} */
  const images = [];

  const flat = Array.isArray(body?.images) ? body.images : [];
  for (const item of flat) {
    const data = typeof item?.data === "string" ? item.data.trim() : "";
    if (!data) continue;
    images.push({
      mimeType: String(item?.mimeType || item?.mime_type || "image/jpeg"),
      data,
    });
  }
  if (images.length) return images;

  /** Одно фото как у бота / multipart-форм: `{ image: { data, mimeType } }`. */
  const one = body?.image;
  if (one && typeof one === "object" && !Array.isArray(one)) {
    const data = typeof one.data === "string" ? one.data.trim() : "";
    if (data) {
      images.push({
        mimeType: String(one.mimeType || one.mime_type || "image/jpeg"),
        data,
      });
      return images;
    }
  }

  const parts = Array.isArray(body?.contents?.[0]?.parts)
    ? body.contents[0].parts
    : [];

  parts.forEach((part) => {
    const inline = part?.inline_data || part?.inlineData;
    const data = typeof inline?.data === "string" ? inline.data.trim() : "";
    if (!data) return;
    images.push({
      mimeType: String(inline?.mime_type || inline?.mimeType || "image/jpeg"),
      data,
    });
  });

  return images;
}

function resolveVideoGenerationCost(durationRaw) {
  return String(durationRaw) === "10" ? 20 : 10;
}

async function uploadVideoInput(path, buffer, mimeType) {
  const upload = () =>
    supabase.storage
      .from(VIDEO_INPUTS_BUCKET)
      .upload(path, buffer, { contentType: mimeType, upsert: false });

  let { error } = await upload();
  // Бакета ещё нет — создаём приватный и пробуем снова.
  if (error && /bucket not found/i.test(String(error.message))) {
    const created = await supabase.storage.createBucket(VIDEO_INPUTS_BUCKET, {
      public: false,
    });
    if (created.error) {
      console.error("Supabase createBucket error", created.error);
      return { ok: false };
    }
    ({ error } = await upload());
  }
  if (error) {
    console.error("Supabase storage upload error", error);
    return { ok: false };
  }

  const signed = await supabase.storage
    .from(VIDEO_INPUTS_BUCKET)
    .createSignedUrl(path, VIDEO_INPUT_URL_TTL_SECONDS);
  if (signed.error || !signed.data?.signedUrl) {
    console.error("Supabase signed URL error", signed.error);
    return { ok: false };
  }
  return { ok: true, url: signed.data.signedUrl };
}

function removeVideoInput(path) {
  if (!supabase || !path) return;
  supabase.storage
    .from(VIDEO_INPUTS_BUCKET)
    .remove([path])
    .then(({ error }) => {
      if (error) console.error("Supabase storage remove error", error);
    });
}

function normalizeWanStatus(statusRaw) {
  return String(statusRaw || "")
    .trim()
    .toLowerCase();
}

function extractWanError(raw) {
  return String(
    raw?.error?.message || raw?.fail_reason || raw?.message || ""
  ).trim();
}

/**
 * Node fetch() (undici) обрывает соединение на середине ответа именно с этим
 * апстримом (SocketError "other side closed", 392-393 байта и тишина) —
 * воспроизводится стабильно, при этом classic `https`-модуль и curl читают
 * тот же ответ без проблем. Поэтому здесь — сырой https.request вместо fetch.
 */
function wanFetchJson(pathname, init = {}) {
  const target = new URL(pathname, WAN_BASE_URL);

  const headers = { ...(init.headers || {}) };
  const hasAuthHeader = Object.keys(headers).some(
    (key) => key.toLowerCase() === "authorization"
  );
  if (!hasAuthHeader) {
    headers["Authorization"] = `Bearer ${WAN_API_KEY}`;
  }

  const body = typeof init.body === "string" ? init.body : undefined;
  if (body) headers["Content-Length"] = Buffer.byteLength(body);

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: target.hostname,
        path: `${target.pathname}${target.search}`,
        method: init.method || "GET",
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let raw = {};
          try {
            raw = text ? JSON.parse(text) : {};
          } catch {
            console.error("Wan response is not valid JSON.", {
              status: res.statusCode,
              bodyPreview: text.slice(0, 500),
            });
          }
          resolve({
            response: {
              ok: Number(res.statusCode) >= 200 && Number(res.statusCode) < 300,
              status: res.statusCode,
            },
            raw,
          });
        });
        res.on("error", reject);
      }
    );
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

/**
 * Раз в сутки: удалить из video-inputs файлы старше 24 часов. Обычно фото
 * удаляется сразу после обработки, но задачи живут в памяти — после рестарта
 * сервера их файлы иначе остались бы в бакете навсегда.
 */
async function sweepVideoInputs() {
  if (!supabase) return;
  const bucket = supabase.storage.from(VIDEO_INPUTS_BUCKET);
  const cutoff = Date.now() - 24 * 60 * 60 * 1000;
  const old = (item) => item?.id && Date.parse(item.created_at) < cutoff;
  const toRemove = [];

  const { data: top, error } = await bucket.list("", { limit: 1000 });
  if (error) {
    if (!/not found/i.test(String(error.message))) console.error("video-inputs sweep list error", error);
    return;
  }
  for (const item of top || []) {
    if (item.id) {
      if (old(item)) toRemove.push(item.name);
      continue;
    }
    // Папка юзера
    const { data: files } = await bucket.list(item.name, { limit: 1000 });
    for (const file of files || []) {
      if (old(file)) toRemove.push(`${item.name}/${file.name}`);
    }
  }
  for (let i = 0; i < toRemove.length; i += 500) {
    const { error: removeError } = await bucket.remove(toRemove.slice(i, i + 500));
    if (removeError) console.error("video-inputs sweep remove error", removeError);
  }
  if (toRemove.length) console.log(`video-inputs sweep: removed ${toRemove.length} files`);
}

if (supabase) {
  const runSweep = () => sweepVideoInputs().catch((e) => console.error("video-inputs sweep error", e));
  setTimeout(runSweep, 2 * 60 * 1000).unref();
  setInterval(runSweep, 24 * 60 * 60 * 1000).unref();
}

function pruneVideoJobMaps() {
  const maxAgeMs = 3 * 60 * 60 * 1000;
  const now = Date.now();
  for (const [id, meta] of videoJobMetaByTaskId) {
    if (now - meta.createdAt > maxAgeMs) {
      removeVideoInput(meta.inputPath);
      videoJobMetaByTaskId.delete(id);
      videoJobResultByTaskId.delete(id);
    }
  }
}

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

async function sendTelegramMessage(chatId, text) {
  if (!TELEGRAM_BOT_TOKEN) {
    throw new Error("TELEGRAM_BOT_TOKEN is not configured");
  }
  if (!chatId) {
    throw new Error("FEEDBACK_CHAT_ID is not configured");
  }

  const url = `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`;
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: chatId,
      text,
      disable_web_page_preview: true,
    }),
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok || data?.ok === false) {
    const detail =
      typeof data?.description === "string"
        ? data.description
        : `HTTP ${response.status}`;
    throw new Error(`Telegram sendMessage failed: ${detail}`);
  }

  return data;
}

function clampFeedbackText(value, max = 2000) {
  return String(value ?? "")
    .trim()
    .slice(0, max);
}

app.post("/api/feedback", async (req, res) => {
  try {
    if (!TELEGRAM_BOT_TOKEN || !FEEDBACK_CHAT_ID) {
      return res.status(503).json({
        error: "Отзывы временно недоступны. Попробуйте позже.",
        code: "FEEDBACK_NOT_CONFIGURED",
      });
    }

    const rating = Number(req.body?.rating);
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      return res.status(400).json({
        error: "Укажите оценку от 1 до 5.",
        code: "INVALID_RATING",
      });
    }

    const liked = clampFeedbackText(req.body?.liked);
    const improve = clampFeedbackText(req.body?.improve);
    if (!liked && !improve) {
      return res.status(400).json({
        error: "Заполните хотя бы одно текстовое поле.",
        code: "EMPTY_FEEDBACK",
      });
    }

    const username = clampFeedbackText(req.body?.username, 64).replace(
      /^@+/,
      ""
    );
    const chatIdFromClient = clampFeedbackText(
      req.body?.chat_id ?? req.body?.chatId,
      64
    );
    const who = username
      ? `@${username}`
      : chatIdFromClient
        ? `ID ${chatIdFromClient}`
        : "Гость";

    const stars = "★".repeat(rating) + "☆".repeat(5 - rating);
    const lines = [
      "📝 Новый отзыв с сайта",
      "",
      `👤 ${who}`,
      `⭐ Оценка: ${stars} (${rating}/5)`,
    ];

    if (liked) {
      lines.push("", "👍 Понравилось:", liked);
    }
    if (improve) {
      lines.push("", "🔧 Можно улучшить:", improve);
    }

    await sendTelegramMessage(FEEDBACK_CHAT_ID, lines.join("\n"));
    return res.json({ ok: true });
  } catch (error) {
    console.error("feedback error", error);
    return res.status(500).json({
      error: "Не удалось отправить отзыв. Попробуйте позже.",
      code: "FEEDBACK_SEND_FAILED",
    });
  }
});

app.get("/auth/telegram/callback", async (req, res) => {
  try {
    const check = isTelegramAuthDataValid(req.query);

    if (!check.valid) {
      return res.redirect(
        `${FRONTEND_ERROR_REDIRECT}&reason=${encodeURIComponent(check.reason)}`
      );
    }

    const chatId = String(req.query.id || "");
    if (!chatId) {
      return res.redirect(`${FRONTEND_ERROR_REDIRECT}&reason=no_id`);
    }

    let user = await getUserByChatId(chatId);
    if (!user && AUTO_CREATE_USER) {
      user = await createUserIfMissing(chatId);
    }
    saveDisplayName(chatId, req.query.first_name || req.query.username);

    setChatCookies(req, res, chatId);
    const redirectTarget = resolvePostAuthRedirect(req);
    return res.redirect(buildSuccessRedirectUrlWithOverride(chatId, redirectTarget));
  } catch (error) {
    console.error("telegram callback error", error);
    return res.redirect(`${FRONTEND_ERROR_REDIRECT}&reason=server_error`);
  }
});

app.get("/auth/google/start", (req, res) => {
  if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
    return res
      .status(503)
      .type("text/plain")
      .send(
        "Google OAuth не настроен: задайте GOOGLE_CLIENT_ID и GOOGLE_CLIENT_SECRET на сервере."
      );
  }

  const redirectUri = resolveGoogleRedirectUri(req);
  if (!redirectUri) {
    return res
      .status(500)
      .type("text/plain")
      .send(
        "Не удалось определить URL бэкенда. Задайте BACKEND_PUBLIC_URL или GOOGLE_REDIRECT_URI."
      );
  }

  const state = crypto.randomBytes(24).toString("hex");
  const isLocalHost =
    req.hostname === "127.0.0.1" || req.hostname === "localhost";

  const common = {
    secure: isLocalHost ? false : COOKIE_SECURE,
    sameSite: isLocalHost ? "Lax" : COOKIE_SAMESITE,
    domain: COOKIE_DOMAIN,
    maxAge: 600000,
    path: "/",
  };

  res.cookie("google_oauth_state", state, { ...common, httpOnly: true });

  const redirectTarget = resolvePostAuthRedirect(req);
  if (redirectTarget) {
    res.cookie(POST_AUTH_REDIRECT_COOKIE, redirectTarget, {
      ...common,
      httpOnly: true,
    });
  }

  const params = new URLSearchParams({
    client_id: GOOGLE_CLIENT_ID,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid email profile",
    state,
    access_type: "online",
    prompt: "select_account",
  });

  res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params}`);
});

app.get("/auth/google/callback", async (req, res) => {
  const clearStateCookie = () => {
    const isLocalHost =
      req.hostname === "127.0.0.1" || req.hostname === "localhost";
    const base = {
      secure: isLocalHost ? false : COOKIE_SECURE,
      sameSite: isLocalHost ? "Lax" : COOKIE_SAMESITE,
      domain: COOKIE_DOMAIN,
      path: "/",
    };
    res.clearCookie("google_oauth_state", base);
  };

  try {
    if (req.query.error) {
      clearStateCookie();
      return res.redirect(
        `${FRONTEND_ERROR_REDIRECT}&reason=${encodeURIComponent(
          String(req.query.error)
        )}`
      );
    }

    const code = String(req.query.code || "").trim();
    const state = String(req.query.state || "").trim();
    const cookieState = String(req.cookies?.google_oauth_state || "").trim();

    if (!code || !state || !cookieState || state !== cookieState) {
      clearStateCookie();
      return res.redirect(`${FRONTEND_ERROR_REDIRECT}&reason=oauth_state`);
    }

    clearStateCookie();

    if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) {
      return res.redirect(`${FRONTEND_ERROR_REDIRECT}&reason=no_google_config`);
    }

    const redirectUri = resolveGoogleRedirectUri(req);
    if (!redirectUri) {
      return res.redirect(`${FRONTEND_ERROR_REDIRECT}&reason=no_redirect_uri`);
    }

    const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: GOOGLE_CLIENT_ID,
        client_secret: GOOGLE_CLIENT_SECRET,
        redirect_uri: redirectUri,
        grant_type: "authorization_code",
      }),
    });

    const tokenJson = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tokenJson.access_token) {
      return res.redirect(`${FRONTEND_ERROR_REDIRECT}&reason=token_exchange`);
    }

    const userinfoRes = await fetch(
      "https://www.googleapis.com/oauth2/v3/userinfo",
      {
        headers: { Authorization: `Bearer ${tokenJson.access_token}` },
      }
    );

    const profile = await userinfoRes.json().catch(() => ({}));
    const sub = String(profile.sub || "").trim();

    if (!sub) {
      return res.redirect(`${FRONTEND_ERROR_REDIRECT}&reason=no_sub`);
    }

    const chatId = `g${sub}`;

    let user = await getUserByChatId(chatId);
    if (!user && AUTO_CREATE_USER) {
      try {
        user = await createUserIfMissing(chatId);
      } catch (_createErr) {
        return res.redirect(
          `${FRONTEND_ERROR_REDIRECT}&reason=create_user_failed`
        );
      }
    }
    saveDisplayName(chatId, profile.given_name || profile.name);

    if (!user) {
      if (!supabase) {
        return res.redirect(
          `${FRONTEND_ERROR_REDIRECT}&reason=no_supabase`
        );
      }
      if (!AUTO_CREATE_USER) {
        return res.redirect(
          `${FRONTEND_ERROR_REDIRECT}&reason=auto_create_off`
        );
      }
      return res.redirect(`${FRONTEND_ERROR_REDIRECT}&reason=user_not_created`);
    }

    setChatCookies(req, res, chatId);
    const redirectTarget = resolvePostAuthRedirect(req);
    res.clearCookie(POST_AUTH_REDIRECT_COOKIE, {
      secure: COOKIE_SECURE,
      sameSite: COOKIE_SAMESITE,
      domain: COOKIE_DOMAIN,
      path: "/",
    });
    return res.redirect(buildSuccessRedirectUrlWithOverride(chatId, redirectTarget));
  } catch (_error) {
    return res.redirect(`${FRONTEND_ERROR_REDIRECT}&reason=server_error`);
  }
});

app.get("/auth/me", requireChatId, async (req, res) => {
  try {
    let user = await getUserByChatId(req.chatId);

    if (!user && AUTO_CREATE_USER) {
      user = await createUserIfMissing(req.chatId);
    }

    if (!user) {
      return res
        .status(401)
        .json({ authenticated: false, error: "Пользователь не найден" });
    }

    return res.json({
      authenticated: true,
      chat_id: req.chatId,
      balance:
        SUPABASE_BALANCE_COLUMN in user ? user[SUPABASE_BALANCE_COLUMN] : null,
      user,
    });
  } catch (error) {
    console.error("auth/me error", error);
    return res
      .status(500)
      .json({ authenticated: false, error: "Ошибка сервера" });
  }
});

app.post("/auth/logout", (_req, res) => {
  const base = {
    secure: COOKIE_SECURE,
    sameSite: COOKIE_SAMESITE,
    domain: COOKIE_DOMAIN,
    path: "/",
  };

  res.clearCookie("chatid", base);
  res.clearCookie("tg_session", base);
  res.clearCookie("google_oauth_state", base);
  res.json({ ok: true });
});

app.get("/api/pricing", requireChatId, async (req, res) => {
  try {
    const plans = await getPricingPlans(SUPABASE_PRICES_TABLE);

    return res.json({
      plans: plans.map(mapPlanForFrontend),
    });
  } catch (error) {
    console.error("pricing error", error);
    return res.status(500).json({ error: "Не удалось загрузить тарифы" });
  }
});

/** Активный код для пилюли под кнопкой «Создать». Без авторизации: показываем всем. */
app.get("/api/promo/active", async (_req, res) => {
  try {
    if (!supabase) return res.json({ promo: null });

    const promo = await getActiveSitePromo();
    return res.json({ promo: promo ? mapPromoForFrontend(promo) : null });
  } catch (error) {
    console.error("promo/active error", error);
    return res.json({ promo: null });
  }
});

/**
 * Новость для модалки на сайте: последняя активная строка из `news`.
 * Публикует её scripts/publish_news.py. Кешируем на минуту — дёргается на каждой странице.
 */
const NEWS_TABLE = "news";
const NEWS_CACHE_MS = 60 * 1000;
let newsCache = { at: 0, news: null };
const newsImageCache = new Map();

async function getActiveNews() {
  if (Date.now() - newsCache.at < NEWS_CACHE_MS) return newsCache.news;

  const { data, error } = await supabase
    .from(NEWS_TABLE)
    .select("id, link")
    .eq("active", true)
    .order("id", { ascending: false })
    .limit(1)
    .maybeSingle();

  if (error) throw error;
  newsCache = { at: Date.now(), news: data || null };
  return newsCache.news;
}

app.get("/api/news/active", async (_req, res) => {
  try {
    if (!supabase) return res.json({ news: null });

    const news = await getActiveNews();
    if (!news) return res.json({ news: null });

    return res.json({
      news: {
        id: news.id,
        link: news.link,
        image: `/api/news/${news.id}/image`,
      },
    });
  } catch (error) {
    console.error("news/active error", error);
    return res.json({ news: null });
  }
});

/** Скрин новости. У каждой новости свой id, поэтому кешируем навсегда. */
app.get("/api/news/:id/image", async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!supabase || !Number.isInteger(id) || id <= 0) {
      return res.status(404).end();
    }

    let image = newsImageCache.get(id);
    if (!image) {
      const { data, error } = await supabase
        .from(NEWS_TABLE)
        .select("image_base64, image_type")
        .eq("id", id)
        .maybeSingle();

      if (error) throw error;
      if (!data?.image_base64) return res.status(404).end();

      image = {
        type: data.image_type || "image/jpeg",
        body: Buffer.from(data.image_base64, "base64"),
      };
      // Держим в памяти только пару последних скринов.
      if (newsImageCache.size >= 3) newsImageCache.clear();
      newsImageCache.set(id, image);
    }

    res.set("Content-Type", image.type);
    res.set("Cache-Control", "public, max-age=31536000, immutable");
    return res.send(image.body);
  } catch (error) {
    console.error("news/image error", error);
    return res.status(500).end();
  }
});

app.post("/api/promo/validate", requireChatId, async (req, res) => {
  try {
    if (!supabase) {
      return res.status(500).json({ error: "Supabase не настроен" });
    }

    const { promo, reason } = await resolvePromoForSite(req.body?.code);
    if (!promo) {
      return res.json({ valid: false, reason });
    }

    return res.json({ valid: true, promo: mapPromoForFrontend(promo) });
  } catch (error) {
    console.error("promo/validate error", error);
    return res.status(500).json({ error: "Не удалось проверить промокод" });
  }
});

app.post("/api/payments/create", requireChatId, async (req, res) => {
  try {
    if (!supabase) {
      return res.status(500).json({ error: "Supabase не настроен" });
    }

    const planId = req.body?.planId;
    if (planId === undefined || planId === null || planId === "") {
      return res.status(400).json({ error: "planId обязателен" });
    }

    const plan = await getPricingPlanById(planId, SUPABASE_PRICES_TABLE);

    if (!plan) {
      return res.status(404).json({ error: "Тариф не найден" });
    }

    const generations = Number(plan?.[SUPABASE_PRICE_GENERATIONS_COLUMN] || 0);
    const amount = Number(plan?.[SUPABASE_PRICE_AMOUNT_COLUMN] || 0);

    if (!Number.isFinite(generations) || generations <= 0) {
      return res
        .status(400)
        .json({ error: "Некорректное количество генераций" });
    }

    if (!Number.isFinite(amount) || amount <= 0) {
      return res.status(400).json({ error: "Некорректная сумма тарифа" });
    }

    // Скидку считает бэк: сумма с фронта не принимается вообще.
    let promo = null;
    if (normalizePromoCode(req.body?.promoCode)) {
      const resolved = await resolvePromoForSite(req.body.promoCode);
      if (!resolved.promo) {
        return res.status(400).json({
          error: "Промокод недействителен",
          reason: resolved.reason,
        });
      }
      promo = resolved.promo;
    }

    // Помеченный пакет скидку не получает, даже если промокод верный.
    const discountPercent =
      promo && !isPlanPromoExcluded(plan) ? Number(promo.percent || 0) : 0;
    const finalAmount = applyPromoDiscount(amount, discountPercent);
    const reference = crypto.randomUUID();

    const payload = discountPercent
      ? `${req.chatId}-${plan[SUPABASE_PRICE_ID_COLUMN]}-p${discountPercent}`
      : `${req.chatId}-${plan[SUPABASE_PRICE_ID_COLUMN]}`;
    const providerRequestBody = {
      paymentMethod: PAYMENT_METHOD,
      description: `Оплата ${generations} генераций для юзера ${
        req.chatId
      }${promo ? ` по промокоду ${promo.code} (−${discountPercent}%)` : ""}`,
      paymentDetails: {
        amount: finalAmount,
        currency: PAYMENT_CURRENCY,
      },
      return: paymentReturnUrl(PAYMENT_RETURN_URL, reference, ALLOWED_ORIGINS, req.body?.returnPath),
      failedUrl: paymentReturnUrl(PAYMENT_FAILED_RETURN_URL, reference, ALLOWED_ORIGINS, req.body?.returnPath),
      payload: `nb2:${reference}:${payload}`,
    };

    const providerHeaders = resolvePaymentProviderHeaders();
    const missingProviderCredentials =
      !providerHeaders[PAYMENT_PROVIDER_MERCHANT_HEADER] ||
      !providerHeaders[PAYMENT_PROVIDER_SECRET_HEADER];

    if (missingProviderCredentials) {
      return res.status(500).json({
        error:
          "Платежи не настроены: отсутствуют X-MerchantId/X-Secret в конфигурации backend.",
      });
    }

    const providerResponse = await fetch(PAYMENT_PROVIDER_URL, {
      method: "POST",
      headers: providerHeaders,
      body: JSON.stringify(providerRequestBody),
    });

    const rawText = await providerResponse.text();
    const raw = parseJsonOrRaw(rawText);

    if (!providerResponse.ok) {
      return res.status(502).json({
        error: raw?.error || "Провайдер оплаты вернул ошибку",
        details: raw,
      });
    }

    const paymentUrl = resolvePaymentUrl(raw);
    if (!paymentUrl) {
      return res.status(502).json({
        error: "Провайдер не вернул ссылку на оплату",
        details: raw,
      });
    }

    await saveCreatedPayment(raw, req.chatId, reference, req.body?.attribution);

    return res.json({
      ok: true,
      paymentUrl,
      paymentRef: reference,
      raw,
      amount: finalAmount,
      basePrice: amount,
      promoCode: promo ? normalizePromoCode(promo.code) : null,
      discountPercent,
    });
  } catch (error) {
    console.error("payments/create error", error);
    return res.status(500).json({ error: "Не удалось создать платеж" });
  }
});

app.get("/api/payments/status/:reference", requireChatId, async (req, res) => {
  const reference = normalizePaymentId(req.params.reference);
  res.set("Cache-Control", "no-store");
  if (!reference || !supabase) return res.sendStatus(404);

  try {
    const { data, error } = await supabase.from(PLATEGA_PAYMENTS_TABLE)
      .select("status")
      .eq("return_ref", reference)
      .eq("chat_id", req.chatId)
      .maybeSingle();
    if (error) throw error;
    if (!data) return res.sendStatus(404);
    return res.json({ status: data.status });
  } catch {
    return res.sendStatus(503);
  }
});

app.post("/api/webhooks/platega", async (req, res) => {
  const receivedAt = new Date();
  try {
    if (!verifyPlategaWebhook(req)) {
      return res.status(401).json({ error: "invalid webhook secret" });
    }

    const body = req.body || {};
    const statusRaw =
      body?.status || body?.payment_status || body?.state || body?.event || "";
    const status = String(statusRaw).toLowerCase();

    const payloadValue =
      body?.payload ||
      body?.data?.payload ||
      body?.object?.payload ||
      body?.transaction?.payload;

    const parsed = parseWebhookPayload(payloadValue);
    if (!parsed) {
      return res.status(400).json({ error: "invalid payload format" });
    }

    const { chatId, planId, discountPercent, checkoutReference } = parsed;
    const transactionId = normalizePaymentId(body.transactionId ?? body.transaction?.id ??
      body.data?.transactionId ?? body.data?.id ?? body.object?.id ?? body.id);

    if (status === "pending") {
      return res.json({ ok: true, pending: true, status });
    }

    if (["canceled", "chargebacked"].includes(status)) {
      if (status === "canceled" && transactionId && supabase) {
        try {
          const { error } = await supabase.from(PLATEGA_PAYMENTS_TABLE).update({ status: "canceled" })
            .eq("transaction_id", transactionId).eq("status", "pending")
            .is("paid_at", null)
            .abortSignal(AbortSignal.timeout(1500));
          if (error) console.error("Could not save Platega cancellation", error.code || "database_error");
        } catch {
          console.error("Could not save Platega cancellation");
        }
      }
      return res.json({ ok: true, ignored: true, status });
    }

    if (status !== "confirmed") {
      return res.json({ ok: true, ignored: true, status });
    }

    if (!transactionId) {
      return res.status(400).json({ error: "invalid transaction id" });
    }

    const { amount, currency, paidAt } = confirmedPaymentDetails(body, receivedAt);
    const { data: disposition, error: recordError } = await supabase.rpc("record_platega_confirmation", {
      p_transaction_id: transactionId,
      p_chat_id: chatId,
      p_checkout_ref: checkoutReference,
      p_plan_id: planId,
      p_discount_percent: discountPercent,
      p_paid_at: paidAt,
      p_paid_amount: amount,
      p_paid_currency: currency,
    });
    if (recordError) throw recordError;
    if (disposition === "needs_review") {
      console.warn("Legacy Platega payment requires reconciliation", { transactionId });
    }
    if (disposition === "needs_review" || disposition === "already_credited") {
      return res.json({ ok: true, status: disposition, payment_id: transactionId });
    }
    if (disposition !== "ready") throw new Error("Unrecognized Platega confirmation result");

    const user = await getUserByChatId(chatId);
    if (!user) {
      return res.status(404).json({ error: "user not found" });
    }

    const plan = await getPricingPlanById(planId, SUPABASE_PRICES_TABLE);

    if (!plan) {
      return res.status(404).json({ error: "pricing plan not found" });
    }

    const generations = Number(plan?.[SUPABASE_PRICE_GENERATIONS_COLUMN] || 0);
    // Генерации выдаём полностью, в total_sum пишем реально оплаченное.
    const priceRub = applyPromoDiscount(
      Number(plan?.[SUPABASE_PRICE_AMOUNT_COLUMN] || 0),
      discountPercent
    );
    const currentBalance = Number(user?.[SUPABASE_BALANCE_COLUMN] || 0);
    const currentTotalSum = Number(user?.[SUPABASE_TOTAL_SUM_COLUMN] || 0);

    const nextBalance = Number.isFinite(currentBalance)
      ? currentBalance + (Number.isFinite(generations) ? generations : 0)
      : generations;

    const nextTotalSum = Number.isFinite(currentTotalSum)
      ? currentTotalSum + (Number.isFinite(priceRub) ? priceRub : 0)
      : priceRub;

    const changes = {
      [SUPABASE_BALANCE_COLUMN]: nextBalance,
      [SUPABASE_TOTAL_SUM_COLUMN]: nextTotalSum,
      // Пакет от 499 ₽ открывает ассистента на 30 дней (уровень — колонка в user_price)
      ...assistantTierGrant(user, plan?.assistant_tier),
    };

    const { data: creditResult, error: creditError } = await supabase.rpc("credit_platega_payment", {
      p_transaction_id: transactionId,
      p_chat_id: chatId,
      p_users_table: SUPABASE_USERS_TABLE,
      p_chat_column: SUPABASE_CHAT_ID_COLUMN,
      p_before: Object.fromEntries(Object.keys(changes).map((key) => [key, user[key] ?? null])),
      p_after: changes,
      p_paid_at: paidAt,
      p_paid_amount: amount,
      p_paid_currency: currency,
    });
    if (creditError) throw creditError;
    if (creditResult === "needs_review" || creditResult === "already_credited") {
      return res.json({ ok: true, status: creditResult, payment_id: transactionId });
    }
    if (creditResult !== "credited") throw new Error("Unrecognized Platega credit result");

    return res.json({
      ok: true,
      chat_id: chatId,
      plan_id: planId,
      payment_id: transactionId,
      balance: nextBalance,
      total_sum: nextTotalSum,
    });
  } catch (error) {
    console.error("webhook error", error);
    return res.status(500).json({ error: "webhook processing failed" });
  }
});

/** Ответ пайплайна без express: роут и ассистент сами решают, что с ним делать. */
const reply = (status, body) => ({ status, body });

/**
 * Генерация картинок: каскад laozhang + резерв/возврат генераций с баланса.
 * reqBody — тот же формат, что у POST /api/generate-image. Возвращает { status, body }.
 */
async function runImageGeneration(chatId, reqBody = {}, options) {
  const requestId = options?.requestId ?? crypto.randomUUID();
  const startedAt = Date.now();
  const result = await generateImage(chatId, reqBody, requestId, options);
  console.info("Image generation completed", {
    request_id: requestId,
    status: result.status,
    code: result.body.code,
    elapsed_ms: Date.now() - startedAt,
    fallback_tier: result.body.fallbackTier,
    model: result.body.imageModel,
  });
  return result;
}

async function generateImage(chatId, reqBody, requestId, { deferCharge = false, signal, imageOptions } = {}) {
  /** Если оплата зарезервирована, но упадём с исключением ниже — вернуть деньги в catch. */
  let pendingRefund = null;
  try {
    if (!LAOZHANG_API_KEY) {
      return reply(500, { error: "LAOZHANG_API_KEY не настроен" });
    }

    let user = await getUserByChatId(chatId);
    if (!user && AUTO_CREATE_USER) {
      user = await createUserIfMissing(chatId);
    }

    if (!user) {
      return reply(401, { error: "Пользователь не найден в Supabase" });
    }

    const rawBalance = Number(user?.[SUPABASE_BALANCE_COLUMN]);
    const currentBalance = Number.isFinite(rawBalance) ? rawBalance : 0;
    const requestedCount = Math.max(1, Number(reqBody?.numberOfImages || 1));

    if (currentBalance < requestedCount) {
      return reply(402, {
        error: "Недостаточно генераций. Пополните баланс.",
        code: "INSUFFICIENT_BALANCE",
        balance: currentBalance,
        required: 1,
      });
    }

    const upstreamPayloadBase = { ...reqBody };

    const rawImagesInBody = Array.isArray(reqBody?.images)
      ? reqBody.images
      : [];
    const hasImageObject =
      reqBody?.image != null && typeof reqBody.image === "object";
    const inlineImages = extractInlineImagesFromRequestBody(upstreamPayloadBase);
    if (
      (rawImagesInBody.length > 0 || hasImageObject) &&
      inlineImages.length === 0
    ) {
      return reply(422, {
        error:
          "Нужен base64 в images[].data или в image.data, не только mimeType. Прикрепите файл заново.",
        code: "MISSING_IMAGE_DATA",
      });
    }

    const geminiNeedsHost =
      Boolean(normalizeEnv(process.env.LAOZHANG_GEMINI_MODEL)) &&
      !/^https?:\/\//i.test(normalizeEnv(process.env.LAOZHANG_GEMINI_MODEL));
    if (!imageOptions && geminiNeedsHost && !LAOZHANG_PRIMARY_HOST) {
      return reply(500, {
        error:
          "Задайте LAOZHANG_URL полным URL (https://…) или укажите LAOZHANG_GEMINI_MODEL полным адресом.",
      });
    }

    let candidateUrl = "";
    if (LAOZHANG_IMAGES_URL) {
      const upstreamCandidates = buildLaozhangUpstreamCandidates(
        LAOZHANG_IMAGES_URL
      );
      if (upstreamCandidates.length) {
        candidateUrl = upstreamCandidates[0];
      }
    }

    const geminiFullUrl = resolveLaozhangAbsoluteUrl(
      LAOZHANG_PRIMARY_HOST,
      LAOZHANG_GEMINI_MODEL
    );

    if (!imageOptions && !candidateUrl && !geminiFullUrl) {
      return reply(500, {
        error:
          "Нет канала генерации: задайте LAOZHANG_URL и/или LAOZHANG_GEMINI_MODEL",
      });
    }

    const transparentBackground = imageOptions ? imageOptions.transparent : reqBody?.transparentBackground === true;
    // В GPT-ветке прозрачность требует PNG. Для Nano Banana 3 формат проверяем в ответе Gemini.
    const imageOutputParams = transparentBackground
      ? { background: "transparent", output_format: "png" }
      : {};

    const buildOpenAiStyleJsonBody = (model) => {
      const prompt = extractPromptText(upstreamPayloadBase);
      const body = {
        model,
        prompt,
        n: Math.max(1, requestedCount),
        response_format: "b64_json",
        ...imageOutputParams,
      };
      // Формат кадра шлёт только ассистент; обычные генерации идут как раньше
      if (typeof reqBody?.size === "string" && reqBody.size) body.size = reqBody.size;

      return body;
    };

    const toBlobFromBase64 = (base64, mimeType) => {
      const clean = String(base64 || "").trim().replace(/^data:.*?;base64,/i, "");
      const buffer = Buffer.from(clean, "base64");
      return new Blob([buffer], { type: mimeType || "image/jpeg" });
    };

    const downloadImageAsBase64 = async (url) => {
      const r = await fetch(url, { signal });
      if (!r.ok) {
        throw new Error(`Не удалось скачать изображение: ${r.status}`);
      }
      const mimeType =
        String(r.headers.get("content-type") || "").trim() || "image/png";
      const ab = await r.arrayBuffer();
      const b64 = Buffer.from(ab).toString("base64");
      return { imageData: b64, mimeType };
    };

    const extractImagesFromRaw = async (rawData) => {
      /** @type {{ imageData: string, mimeType: string }[]} */
      const out = [];

      // OpenAI Images API shape: { data: [{ b64_json | url }] }
      const dataArr = Array.isArray(rawData?.data) ? rawData.data : [];
      for (const item of dataArr) {
        if (typeof item?.b64_json === "string" && item.b64_json.trim()) {
          out.push({ imageData: item.b64_json.trim(), mimeType: "image/png" });
          continue;
        }
        if (typeof item?.url === "string" && item.url.trim()) {
          out.push(await downloadImageAsBase64(item.url.trim()));
        }
      }

      if (out.length) return out;

      // Back-compat: previously handled Gemini-like inline_data.
      const parts =
        rawData?.candidates?.[0]?.content?.parts ||
        rawData?.data?.candidates?.[0]?.content?.parts ||
        [];

      const inline = Array.isArray(parts)
        ? parts
            .map((part) => {
              if (part?.thought) return null;
              const inner = part?.inline_data || part?.inlineData;
              if (typeof inner?.data !== "string") return null;
              return {
                imageData: String(inner.data).trim(),
                mimeType: String(inner?.mime_type || inner?.mimeType || "image/png"),
              };
            })
            .filter(Boolean)
        : [];

      return inline;
    };

    const generatedImages = [];
    const generationErrors = [];

    const normalizeUpstreamErrorMessage = (rawError) => {
      if (typeof rawError === "string" && rawError.trim()) return rawError;
      if (rawError?.message) return String(rawError.message);
      if (rawError?.localized_message)
        return String(rawError.localized_message);
      if (rawError?.type) return String(rawError.type);
      return "Ошибка сервиса";
    };

    const laozhangSocketRetries = Math.max(
      0,
      Math.min(3, Number(process.env.LAOZHANG_SOCKET_RETRIES || 1))
    );
    const laozhangSocketRetryDelayMs = Math.max(
      500,
      Number(process.env.LAOZHANG_SOCKET_RETRY_DELAY_MS || 2500)
    );

    let lastError = {
      index: 1,
      status: 502,
      message: "Ошибка сервиса",
    };

    const providerCode = (raw) => {
      const code = raw?.error?.code;
      return typeof code === "number" ||
        (typeof code === "string" && /^[a-z_]{1,64}$/i.test(code))
        ? code
        : undefined;
    };

    const attemptUpstream = async (url, apiKey, attemptIndex, model, socketTry) => {
      const prompt = extractPromptText(upstreamPayloadBase);

      const useEdits = inlineImages.length > 0;
      const endpointUrl = url;
      const { requestUrl, headers } = buildLaozhangRequest(endpointUrl, {
        apiKey,
      });

      let upstreamResponse;
      let raw;
      const startedAt = Date.now();
      const controller = new AbortController();
      // Только страница «Убрать фон» (флаг gptOnly от неё) ждёт дольше —
      // генерации с главной, в т.ч. с прозрачным фоном, работают как раньше
      const configuredTimeoutMs = reqBody?.gptOnly === true
        ? 300_000
        : Number(process.env.LAOZHANG_TIMEOUT_MS || 180_000);
      const timeoutMs =
        Number.isFinite(configuredTimeoutMs) && configuredTimeoutMs > 0
          ? Math.min(Math.max(configuredTimeoutMs, 10_000), 10 * 60_000)
          : 180_000;
      const timeout = setTimeout(() => controller.abort(), timeoutMs);

      const fetchUrl = useEdits
        ? requestUrl.replace(/\/images\/generations\b/i, "/images/edits")
        : requestUrl;

      try {
        if (!useEdits) {
          const jsonBody = buildOpenAiStyleJsonBody(model);
          upstreamResponse = await fetch(fetchUrl, {
            method: "POST",
            signal: signal ? AbortSignal.any([signal, controller.signal]) : controller.signal,
            headers,
            body: JSON.stringify(jsonBody),
          });
        } else {
          // Images edits: multipart — model, prompt, image (@file).
          const form = new FormData();
          form.append("model", model);
          form.append(
            "prompt",
            prompt ||
              "Use the provided image as the source. Preserve subject and composition."
          );

          inlineImages.forEach((item, index) => {
            const blob = toBlobFromBase64(item.data, item.mimeType);
            const ext = (item.mimeType || "").includes("png") ? "png" : "jpg";
            form.append(
              "image",
              blob,
              index === 0 ? `source.${ext}` : `source${index}.${ext}`
            );
          });

          for (const [key, value] of Object.entries(imageOutputParams)) {
            form.append(key, value);
          }
          if (typeof reqBody?.size === "string" && reqBody.size) {
            form.append("size", reqBody.size);
          }

          const multipartHeaders = new Headers();
          if (headers.Authorization)
            multipartHeaders.set("Authorization", headers.Authorization);

          upstreamResponse = await fetch(fetchUrl, {
            method: "POST",
            signal: signal ? AbortSignal.any([signal, controller.signal]) : controller.signal,
            headers: multipartHeaders,
            body: form,
          });
        }
        raw = await upstreamResponse.json().catch((error) => {
          if (controller.signal.aborted || signal?.aborted) throw error;
          return {};
        });
      } finally {
        clearTimeout(timeout);
      }

      if (!upstreamResponse.ok) {
        console.warn("Laozhang upstream non-OK response.", {
          request_id: requestId,
          attempt: attemptIndex,
          socketTry,
          model,
          status: upstreamResponse.status,
          provider_code: providerCode(raw),
          elapsed_ms: Date.now() - startedAt,
          timeout_ms: timeoutMs,
        });
        lastError = {
          index: attemptIndex,
          status: upstreamResponse.status,
          code: providerCode(raw),
          message: normalizeUpstreamErrorMessage(raw?.error || raw),
        };
        return false;
      }

      const extractedImages = await extractImagesFromRaw(raw);

      console.info("Laozhang upstream response processed", {
        request_id: requestId,
        attempt: attemptIndex,
        socketTry,
        model,
        status: upstreamResponse.status,
        elapsed_ms: Date.now() - startedAt,
        image_count: extractedImages.length,
      });
      if (!extractedImages.length) {
        lastError = {
          index: attemptIndex,
          status: 502,
          message: "Сервис вернул ответ без изображения",
        };
        return false;
      }

      for (const item of extractedImages) {
        generatedImages.push({
          imageData: item.imageData,
          mimeType: item.mimeType,
          raw,
        });
      }
      return true;
    };

    const attemptGeminiUpstream = async (url, apiKey, attemptIndex, socketTry, nativeModel) => {
      const prompt = extractPromptText(upstreamPayloadBase);
      const parts = [];
      const text = typeof prompt === "string" ? prompt.trim() : "";
      if (text) parts.push({ text });
      if (nativeModel === NANO_BANANA_3) {
        parts.push({ text: "Return one flattened raster image. Do not output layers, SVG or multiple versions." });
      }

      for (const img of inlineImages) {
        const clean = String(img.data || "")
          .trim()
          .replace(/^data:.*?;base64,/i, "");
        if (!clean) continue;
        parts.push({
          inline_data: {
            mime_type: img.mimeType || "image/jpeg",
            data: clean,
          },
        });
      }

      if (!parts.length) {
        parts.push({
          text: "Generate an image according to the user request.",
        });
      }

      const imageConfig = {
        ...(typeof reqBody?.aspectRatio === "string" && { aspectRatio: reqBody.aspectRatio }),
        ...(imageOptions && { imageSize: imageOptions.size }),
        ...(nativeModel === NANO_BANANA_3 && { background: transparentBackground ? "transparent" : "opaque" }),
      };
      const jsonBody = {
        contents: [{ role: "user", parts }],
        generationConfig: {
          responseModalities: imageOptions ? ["IMAGE"] : ["TEXT", "IMAGE"],
          ...(Object.keys(imageConfig).length && { imageConfig }),
        },
      };

      const { requestUrl, headers } = buildLaozhangRequest(url, {
        apiKey,
      });

      let upstreamResponse;
      let raw;
      const startedAt = Date.now();
      const controller = new AbortController();
      const configuredTimeoutMs = Number(process.env.LAOZHANG_TIMEOUT_MS || 180_000);
      const timeoutMs =
        Number.isFinite(configuredTimeoutMs) && configuredTimeoutMs > 0
          ? Math.min(Math.max(configuredTimeoutMs, 10_000), 10 * 60_000)
          : 180_000;
      const timeout = setTimeout(() => controller.abort(), timeoutMs);

      try {
        upstreamResponse = await fetch(requestUrl, {
          method: "POST",
          signal: signal ? AbortSignal.any([signal, controller.signal]) : controller.signal,
          headers,
          body: JSON.stringify(jsonBody),
        });
        raw = await upstreamResponse.json().catch((error) => {
          if (controller.signal.aborted || signal?.aborted) throw error;
          return {};
        });
      } finally {
        clearTimeout(timeout);
      }

      if (!upstreamResponse.ok) {
        console.warn("Laozhang Gemini upstream non-OK response.", {
          request_id: requestId,
          attempt: attemptIndex,
          socketTry,
          model: nativeModel,
          status: upstreamResponse.status,
          provider_code: providerCode(raw),
          elapsed_ms: Date.now() - startedAt,
          timeout_ms: timeoutMs,
        });
        lastError = {
          index: attemptIndex,
          status: upstreamResponse.status,
          code: providerCode(raw),
          message: normalizeUpstreamErrorMessage(
            raw?.error || raw?.message || raw
          ),
        };
        return false;
      }

      const candidates = Array.isArray(raw?.candidates) ? raw.candidates : [];
      const blocked = [raw?.promptFeedback?.blockReason, ...candidates.map(candidate => candidate?.finishReason)]
        .some(reason => /^(?:IMAGE_)?(?:SAFETY|PROHIBITED_CONTENT|BLOCKLIST)$/i.test(reason || ""));
      if (blocked) {
        lastError = { index: attemptIndex, status: 451, code: "content_safety" };
        return false;
      }
      let extractedImages = await extractImagesFromRaw(raw);
      if (imageOptions) {
        extractedImages = extractedImages.filter(item => /^image\/(?:png|jpeg|webp)$/i.test(item.mimeType));
      }
      if (imageOptions?.size === "2K" || imageOptions?.transparent) {
        const validated = [];
        for (const item of extractedImages) {
          try {
            const image = sharp(Buffer.from(item.imageData, "base64"), { limitInputPixels: 16_000_000 });
            const meta = await image.metadata();
            // Поддерживаем разные пропорции 2K, отсекаем ответ размером 1K.
            if (imageOptions.size === "2K" && meta.width * meta.height < 3_000_000) continue;
            if (imageOptions.transparent) {
              if (meta.format !== "png" || !meta.hasAlpha) continue;
              const { channels } = await image.stats();
              const alpha = channels.at(-1);
              if (alpha.min === 255 || alpha.max === 0) continue;
              item.mimeType = "image/png";
            }
            validated.push(item);
          } catch { /* Некорректный файл не выдаём пользователю. */ }
        }
        extractedImages = validated;
      }

      console.info("Laozhang Gemini upstream response processed", {
        request_id: requestId,
        attempt: attemptIndex,
        socketTry,
        model: nativeModel,
        status: upstreamResponse.status,
        elapsed_ms: Date.now() - startedAt,
        image_count: extractedImages.length,
      });
      if (!extractedImages.length) {
        lastError = {
          index: attemptIndex,
          status: 502,
          message: "Сервис не вернул изображение требуемого формата",
        };
        return false;
      }

      for (const item of extractedImages) {
        generatedImages.push({
          imageData: item.imageData,
          mimeType: item.mimeType,
          raw,
        });
      }
      return true;
    };

    const runLaozhangAttempt = async (url, apiKey, attemptIndex, model) => {
      const maxSocketAttempts = 1 + laozhangSocketRetries;

      for (let socketTry = 0; socketTry < maxSocketAttempts; socketTry++) {
        const startedAt = Date.now();
        if (socketTry > 0) {
          await new Promise((r) =>
            setTimeout(r, laozhangSocketRetryDelayMs)
          );
          console.warn("Laozhang socket retry after transient failure.", {
            request_id: requestId,
            model,
            attempt: attemptIndex,
            socketTry: socketTry + 1,
          });
        }

        try {
          const ok = await attemptUpstream(url, apiKey, attemptIndex, model, socketTry + 1);
          if (ok) return true;
          return false;
        } catch (error) {
          const cause = error?.cause;
          const netCode = error?.code || cause?.code || "";
          const causeMsg = String(cause?.message || "");
          const transient =
            netCode === "EPIPE" ||
            netCode === "UND_ERR_SOCKET" ||
            /other side closed|ECONNRESET|ETIMEDOUT/i.test(causeMsg);

          console.error("Laozhang upstream fetch exception.", {
            request_id: requestId,
            model,
            attempt: attemptIndex,
            socketTry: socketTry + 1,
            elapsed_ms: Date.now() - startedAt,
            message: String(error?.message || error || "unknown error"),
            name: error?.name || "",
            code: netCode,
            errno: error?.errno || cause?.errno || "",
            syscall: error?.syscall || cause?.syscall || "",
            cause: cause
              ? {
                  name: cause?.name,
                  message: causeMsg,
                  code: cause?.code,
                }
              : null,
            hint:
              netCode === "EPIPE" || netCode === "UND_ERR_SOCKET"
                ? "Соединение с API оборвалось во время запроса (сеть, таймаут или обрыв на стороне upstream)."
                : undefined,
          });

          const isAbort = error?.name === "AbortError";
          lastError = {
            index: attemptIndex,
            status: isAbort ? 504 : 503,
            message:
              error?.message ||
              (isAbort ? "timeout" : "Ошибка сервиса"),
          };

          if (transient && !isAbort && socketTry < maxSocketAttempts - 1) {
            continue;
          }
          return false;
        }
      }

      return false;
    };

    const runGeminiAttempt = async (url, apiKey, attemptIndex, nativeModel) => {
      const maxSocketAttempts = 1 + laozhangSocketRetries;

      for (let socketTry = 0; socketTry < maxSocketAttempts; socketTry++) {
        const startedAt = Date.now();
        if (socketTry > 0) {
          await new Promise((r) =>
            setTimeout(r, laozhangSocketRetryDelayMs)
          );
          console.warn("Laozhang Gemini socket retry after transient failure.", {
            request_id: requestId,
            model: nativeModel,
            attempt: attemptIndex,
            socketTry: socketTry + 1,
          });
        }

        try {
          const ok = await attemptGeminiUpstream(url, apiKey, attemptIndex, socketTry + 1, nativeModel);
          if (ok) return true;
          return false;
        } catch (error) {
          const cause = error?.cause;
          const netCode = error?.code || cause?.code || "";
          const causeMsg = String(cause?.message || "");
          const transient =
            netCode === "EPIPE" ||
            netCode === "UND_ERR_SOCKET" ||
            /other side closed|ECONNRESET|ETIMEDOUT/i.test(causeMsg);

          console.error("Laozhang Gemini upstream fetch exception.", {
            request_id: requestId,
            model: nativeModel,
            attempt: attemptIndex,
            socketTry: socketTry + 1,
            elapsed_ms: Date.now() - startedAt,
            message: String(error?.message || error || "unknown error"),
            name: error?.name || "",
            code: netCode,
            errno: error?.errno || cause?.errno || "",
            syscall: error?.syscall || cause?.syscall || "",
            cause: cause
              ? {
                  name: cause?.name,
                  message: causeMsg,
                  code: cause?.code,
                }
              : null,
            hint:
              netCode === "EPIPE" || netCode === "UND_ERR_SOCKET"
                ? "Соединение с API оборвалось во время запроса (сеть, таймаут или обрыв на стороне upstream)."
                : undefined,
          });

          const isAbort = error?.name === "AbortError";
          lastError = {
            index: attemptIndex,
            status: isAbort ? 504 : 503,
            message:
              error?.message ||
              (isAbort ? "timeout" : "Ошибка сервиса"),
          };

          if (transient && !isAbort && socketTry < maxSocketAttempts - 1) {
            continue;
          }
          return false;
        }
      }

      return false;
    };

    const tierDefs = [];
    const addGemini = (url, model) => {
      const attempt = tierDefs.length + 1;
      tierDefs.push({ model, run: () => runGeminiAttempt(url, LAOZHANG_API_KEY, attempt, model) });
    };
    const addGpt = model => {
      const attempt = tierDefs.length + 1;
      tierDefs.push({ model, run: () => runLaozhangAttempt(candidateUrl, LAOZHANG_API_KEY, attempt, model) });
    };
    const configuredGeminiId = /\/models\/([^/:]+):generateContent/i.exec(geminiFullUrl)?.[1];
    if (imageOptions?.model === NANO_BANANA_3) addGemini(nanoBananaUrl(NANO_BANANA_3), NANO_BANANA_3);
    if (imageOptions && !transparentBackground) {
      const url = configuredGeminiId === NANO_BANANA_21 ? geminiFullUrl : nanoBananaUrl(NANO_BANANA_21);
      addGemini(url, NANO_BANANA_21);
    }
    // Основной генератор сохраняет прежний порядок. В чате GPT — резерв только для 1K без альфы.
    if (candidateUrl && (!imageOptions || (!transparentBackground && imageOptions.size === "1K"))) {
      addGpt(GPT_MODEL);
      if (!transparentBackground && GPT_FALLBACK_MODEL && GPT_FALLBACK_MODEL !== GPT_MODEL) addGpt(GPT_FALLBACK_MODEL);
    }
    if (!imageOptions && geminiFullUrl && !transparentBackground) {
      addGemini(geminiFullUrl, configuredGeminiId || NANO_BANANA_21);
    }
    signal?.throwIfAborted();
    const reservation = deferCharge ? { ok: true, balance: currentBalance } : await reserveBalance(
      chatId,
      SUPABASE_BALANCE_COLUMN,
      requestedCount
    );
    if (!reservation.ok) {
      return reply(402, {
        error: "Недостаточно генераций. Пополните баланс.",
        code: "INSUFFICIENT_BALANCE",
        balance: reservation.balance,
        required: requestedCount,
      });
    }
    let nextBalance = reservation.balance;
    if (!deferCharge) pendingRefund = { column: SUPABASE_BALANCE_COLUMN, amount: requestedCount };

    const cascadeTotal = tierDefs.length;
    const reconnectNotices = [];
    let fallbackTierUsed = 0;

    const isSafetyFailure = error => error.status === 451
      || ["image_safety", "moderation_blocked", "content_safety"].includes(String(error.code || "").toLowerCase())
      || /safety|content policy|moderation/i.test(error.message || "");

    for (let i = 0; i < tierDefs.length; i++) {
      signal?.throwIfAborted();
      if (i > 0) {
        const msg = `Переподключаемся x${i + 1}/${cascadeTotal}…`;
        reconnectNotices.push(msg);
        console.warn("Laozhang cascade", {
          request_id: requestId,
          step: i + 1,
          total: cascadeTotal,
          message: msg,
        });
      }
      generatedImages.length = 0;
      const ok = await tierDefs[i].run();
      if (ok) {
        fallbackTierUsed = i + 1;
        break;
      }
      if (isSafetyFailure(lastError)) break;
    }

    signal?.throwIfAborted();
    if (!generatedImages.length) {
      const refunded = deferCharge ? null : await refundBalance(
        chatId,
        SUPABASE_BALANCE_COLUMN,
        requestedCount
      );
      if (refunded != null) nextBalance = refunded;

      generationErrors.push(lastError);
      const msg = String(lastError?.message || "");
      const safetyRejected =
        isSafetyFailure(lastError) ||
        /safety|rejected by the|content policy|moderation|not allowed/i.test(
          msg
        );
      if (safetyRejected) {
        return reply(422, {
          error:
            "Запрос отклонён модерацией провайдера. Смените формулировку или другое фото.",
          code: "GENERATION_SAFETY",
          details: generationErrors,
          balance: nextBalance,
        });
      }
      const socketLikeFailure =
        Number(lastError?.status) === 503 &&
        /fetch failed|socket|timeout/i.test(msg);
      // Прозрачный режим не переключается на модель без поддержки альфа-канала.
      if (transparentBackground) {
        // 451 = модерация провайдера (content_safety): сообщение у неё пустое,
        // общая проверка на «safety» выше её не ловит
        const moderated = Number(lastError?.status) === 451;
        return reply(422, {
          error: moderated
            ? "Модерация нейросети не пропустила это фото. Генерация не списана — попробуйте другое фото."
            : "Прозрачный фон сейчас недоступен — нейросеть не ответила. Генерация не списана, попробуйте позже.",
          code: moderated ? "TRANSPARENT_SAFETY" : "TRANSPARENT_UNAVAILABLE",
          details: generationErrors,
          balance: nextBalance,
        });
      }
      return reply(502, {
        error: socketLikeFailure
          ? "Соединение с сервисом генерации оборвалось (часто на запросах с фото). Повторите через несколько секунд."
          : "Ошибка генерации, попробуйте еще раз через 10 секунд",
        code: "GENERATION_FAILED_ALL",
        details: generationErrors,
        balance: nextBalance,
      });
    }

    const chargedCount = generatedImages.length;

    // Зарезервировали requestedCount, но реально сгенерировалось меньше — вернём разницу.
    if (!deferCharge && chargedCount < requestedCount) {
      const refunded = await refundBalance(
        chatId,
        SUPABASE_BALANCE_COLUMN,
        requestedCount - chargedCount
      );
      if (refunded != null) nextBalance = refunded;
    }

    pendingRefund = null;
    return reply(200, {
      imageData: generatedImages[0].imageData,
      images: generatedImages.map((item) => ({
        data: item.imageData,
        mimeType: item.mimeType || "image/png",
      })),
      balance: nextBalance,
      charged: chargedCount,
      requested: requestedCount,
      partial: generatedImages.length < requestedCount,
      failed: Math.max(0, requestedCount - generatedImages.length),
      errors: generationErrors,
      fallbackTier: fallbackTierUsed,
      imageModel: tierDefs[fallbackTierUsed - 1]?.model,
      cascadeTotal,
      reconnectNotices:
        fallbackTierUsed > 1 ? reconnectNotices : [],
    });
  } catch (error) {
    console.error("generate error", { request_id: requestId, name: error?.name, code: error?.code });
    if (pendingRefund) {
      try {
        await refundBalance(
          chatId,
          pendingRefund.column,
          pendingRefund.amount
        );
      } catch (refundError) {
        console.error(
          "generate error: refund after exception also failed",
          refundError
        );
      }
    }
    return reply(500, { error: "Внутренняя ошибка сервера" });
  }
}

registerSiteImageRequests({
  app, requireChatId, supabase, runImageGeneration,
  usersTable: SUPABASE_USERS_TABLE, idColumn: SUPABASE_CHAT_ID_COLUMN,
  balanceColumn: SUPABASE_BALANCE_COLUMN,
  ensureUser: async chatId => await getUserByChatId(chatId)
    || (AUTO_CREATE_USER ? await createUserIfMissing(chatId) : null),
});

app.post("/api/generate-video/start", requireChatId, async (req, res) => {
  try {
    if (!WAN_API_KEY) {
      return res.status(500).json({ error: "LAOZHANG_WAN_API_KEY не настроен" });
    }

    let user = await getUserByChatId(req.chatId);
    if (!user && AUTO_CREATE_USER) {
      user = await createUserIfMissing(req.chatId);
    }

    if (!user) {
      return res
        .status(401)
        .json({ error: "Пользователь не найден в Supabase" });
    }

    const rawBalance = Number(user?.[SUPABASE_BALANCE_COLUMN]);
    const currentBalance = Number.isFinite(rawBalance) ? rawBalance : 0;

    const duration = String(req.body?.duration) === "10" ? "10" : "5";
    const cost = resolveVideoGenerationCost(duration);

    if (currentBalance < cost) {
      return res.status(402).json({
        error: "Недостаточно генераций. Пополните баланс.",
        code: "INSUFFICIENT_BALANCE",
        balance: currentBalance,
        required: cost,
      });
    }

    const promptText = extractPromptText(req.body);

    const imageBase64 = String(req.body?.imageBase64 || "").trim();
    if (!imageBase64) {
      return res.status(400).json({ error: "Нужно загрузить изображение." });
    }

    let buffer;
    try {
      buffer = Buffer.from(imageBase64, "base64");
    } catch {
      return res.status(400).json({ error: "Некорректное изображение." });
    }

    const maxBytes = 18 * 1024 * 1024;
    if (!buffer.length || buffer.length > maxBytes) {
      return res.status(413).json({ error: "Файл слишком большой." });
    }

    const mimeType = String(req.body?.mimeType || "image/jpeg").trim();
    const ext =
      mimeType.includes("png") ? "png" : mimeType.includes("webp") ? "webp" : "jpg";

    if (!supabase) {
      return res.status(500).json({ error: "Supabase не настроен" });
    }
    const inputPath = `${req.chatId}/${crypto.randomUUID()}.${ext}`;
    const upload = await uploadVideoInput(inputPath, buffer, mimeType);
    if (!upload.ok) {
      return res.status(502).json({
        error: "Не удалось загрузить картинку.",
        code: "VIDEO_INPUT_UPLOAD_FAILED",
      });
    }
    const imageUrl = upload.url;

    const wanInput = {
      media: [{ type: "first_frame", url: imageUrl }],
    };
    if (promptText) wanInput.prompt = promptText;

    const { response: wanRes, raw: wanRaw } = await wanFetchJson(
      "/wan/api/v1/services/aigc/video-generation/video-synthesis",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-DashScope-Async": "enable",
        },
        body: JSON.stringify({
          model: WAN_I2V_MODEL,
          input: wanInput,
          parameters: {
            resolution: WAN_RESOLUTION,
            duration: Number(duration),
            prompt_extend: true,
            watermark: false,
          },
        }),
      }
    );

    const taskId = String(wanRaw?.output?.task_id || "").trim();
    console.log("Wan create", {
      status: wanRes.status,
      taskId,
      requestId: wanRaw?.request_id || "",
      model: WAN_I2V_MODEL,
      duration: Number(duration),
    });

    if (!wanRes.ok || !taskId) {
      console.error("Wan create failed", wanRaw);
      removeVideoInput(inputPath);
      return res.status(502).json({
        error:
          "Не получилось запустить генерацию видео. Попробуй другое фото или повтори позже.",
        code: "WAN_CREATE_FAILED",
        detail: extractWanError(wanRaw) || String(wanRaw?.code || ""),
      });
    }

    pruneVideoJobMaps();
    videoJobMetaByTaskId.set(taskId, {
      chatId: String(req.chatId),
      cost,
      createdAt: Date.now(),
      inputPath,
    });

    return res.json({
      taskId,
      cost,
    });
  } catch (error) {
    console.error("generate-video start error", error);
    return res.status(500).json({ error: "Внутренняя ошибка сервера" });
  }
});

app.get("/api/generate-video/status", requireChatId, async (req, res) => {
  try {
    if (!WAN_API_KEY) {
      return res.status(500).json({ error: "LAOZHANG_WAN_API_KEY не настроен" });
    }

    const taskId = String(req.query?.taskId || "").trim();
    if (!taskId) {
      return res.status(400).json({ error: "Нужен taskId." });
    }

    const meta = videoJobMetaByTaskId.get(taskId);
    if (!meta || meta.chatId !== String(req.chatId)) {
      return res.status(404).json({ error: "Задача не найдена." });
    }

    if (videoJobResultByTaskId.has(taskId)) {
      const cached = videoJobResultByTaskId.get(taskId);
      return res.json({
        state: "success",
        videoUrl: cached.videoUrl,
        balance: cached.balance,
        charged: cached.cost,
        cached: true,
      });
    }

    const { response: wanRes, raw: wanRaw } = await wanFetchJson(
      `/v1/tasks/${encodeURIComponent(taskId)}`,
      { method: "GET" }
    );

    if (!wanRes.ok) {
      console.error("Wan status HTTP error", { taskId, status: wanRes.status, raw: wanRaw });
      return res.status(502).json({
        error: "Ошибка сервиса генерации видео.",
        code: "WAN_STATUS_HTTP",
      });
    }

    const state = normalizeWanStatus(wanRaw?.status);

    if (state === "submitted" || state === "in_progress") {
      return res.json({
        state: "pending",
        progress: wanRaw?.progress || "",
      });
    }

    if (state !== "completed") {
      console.error("Wan task failed", { taskId, raw: wanRaw });
      removeVideoInput(meta.inputPath);
      videoJobMetaByTaskId.delete(taskId);
      return res.json({
        state: "failed",
        error: "Генерация видео не удалась. Попробуй другое фото или промт.",
        detail: extractWanError(wanRaw),
      });
    }

    const videoUrl = String(wanRaw?.result_url || "").trim();
    if (!videoUrl) {
      console.error("Wan completed without result_url", { taskId, raw: wanRaw });
      return res.status(502).json({
        error: "Сервис не вернул ссылку на видео.",
        code: "WAN_NO_VIDEO_URL",
      });
    }

    let user = await getUserByChatId(req.chatId);
    if (!user && AUTO_CREATE_USER) {
      user = await createUserIfMissing(req.chatId);
    }
    if (!user) {
      return res.status(401).json({ error: "Пользователь не найден." });
    }


    // CAS вместо read-then-write: несколько параллельных опросов статуса одной
    // и той же задачи (или разных задач) не должны списать баланс дважды/в минус.
    const reservation = await reserveBalance(
      req.chatId,
      SUPABASE_BALANCE_COLUMN,
      meta.cost
    );
    if (!reservation.ok) {
      return res.status(402).json({
        error: "Недостаточно генераций на момент завершения.",
        code: "INSUFFICIENT_BALANCE",
        balance: reservation.balance,
        required: meta.cost,
      });
    }
    const nextBalance = reservation.balance;


    videoJobResultByTaskId.set(taskId, {
      videoUrl,
      balance: nextBalance,
      cost: meta.cost,
    });
    removeVideoInput(meta.inputPath);
    videoJobMetaByTaskId.delete(taskId);

    return res.json({
      state: "success",
      videoUrl,
      balance: nextBalance,
      charged: meta.cost,
    });
  } catch (error) {
    console.error("generate-video status error", error);
    return res.status(500).json({ error: "Внутренняя ошибка сервера" });
  }
});

// «Промт по фото»: POST /api/describe-image (логика — в describe.js)
registerDescribeRoutes(app, {
  requireChatId,
  buildLaozhangRequest,
  apiKey: LAOZHANG_API_KEY,
  apiHost: LAOZHANG_PRIMARY_HOST,
  normalizeEnv,
});

// ИИ-ассистент: /api/assistant/* (логика — в assistant.js)
registerAssistantRoutes(app, {
  supabase,
  requireChatId,
  apiKey: LAOZHANG_API_KEY,
  usersTable: SUPABASE_USERS_TABLE,
  idColumn: SUPABASE_CHAT_ID_COLUMN,
  balanceColumn: SUPABASE_BALANCE_COLUMN,
  getUserByChatId,
  createUserIfMissing,
  autoCreateUser: AUTO_CREATE_USER,
  runImageGeneration,
  refundBalance,
  getPricingPlans: () => getPricingPlans(SUPABASE_PRICES_TABLE), // {{tariffs}} в промте
  mapPlanForFrontend,
  webSearch,
});

const server = app.listen(PORT, () => {
  const addr = server.address();
  if (!server.listening || !addr) {
    return;
  }

  console.log(
    `Config: table=${SUPABASE_USERS_TABLE}, chatColumn=${SUPABASE_CHAT_ID_COLUMN}, versionColumn=${SUPABASE_VERSION_COLUMN}, pricesTable=${SUPABASE_PRICES_TABLE}, origins=${ALLOWED_ORIGINS.join(
      ","
    )}`
  );

  console.log(
    `Payments: provider=${PAYMENT_PROVIDER_URL}, authMode=${PAYMENT_PROVIDER_AUTH_MODE}, return=${PAYMENT_RETURN_URL}, merchant=${
      PAYMENT_PROVIDER_MERCHANT_ID ? "set" : "missing"
    }, secret=${PAYMENT_PROVIDER_SECRET ? "set" : "missing"}`
  );

  console.log(
    `Wan video: apiKey=${WAN_API_KEY ? "set" : "missing"}, base=${WAN_BASE_URL}, model=${WAN_I2V_MODEL}`
  );

  console.log(
    `Laozhang cascade: GPT_MODEL=${GPT_MODEL} → GPT_FALLBACK_MODEL=${GPT_FALLBACK_MODEL || "—"} → LAOZHANG_GEMINI_MODEL=${LAOZHANG_GEMINI_MODEL || "—"}`
  );

  console.log(
    `Feedback: chatId=${FEEDBACK_CHAT_ID ? "set" : "missing"}, botToken=${
      TELEGRAM_BOT_TOKEN ? "set" : "missing"
    }`
  );

  console.log(`Backend started on port ${PORT}`);
  startPaymentConversions({ supabase, token: METRIKA_OFFLINE_TOKEN });
});

// Give completed HTTP metric events a chance to reach Supabase on a normal restart.
let shuttingDown = false;
function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  const deadline = setTimeout(() => process.exit(0), 10_000);
  void httpStats.flush();
  server.close(async () => {
    await httpStats.flush();
    clearTimeout(deadline);
    process.exit(0);
  });
}
process.once("SIGTERM", shutdown);
process.once("SIGINT", shutdown);

server.on("error", (err) => {
  if (err?.code === "EADDRINUSE") {
    console.error(
      `Port ${PORT} is already in use. Stop the other process or set PORT in .env`
    );
  } else {
    console.error("Server listen error:", err);
  }
  process.exit(1);
});

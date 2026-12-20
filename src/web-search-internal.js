// Закрытый внутренний маршрут для тестовой копии VIBE GPT в n8n:
// POST /api/internal/web-search. Секрет только у n8n, проект привязан к секрету на сервере.

import express from "express";
import crypto from "node:crypto";
import { SEARCH_STATUSES } from "./web-search.js";

export const INTERNAL_WEB_SEARCH_PATH = "/api/internal/web-search";
export const INTERNAL_WEB_SEARCH_STATS_PATH = "/api/internal/web-search/stats";
export const INTERNAL_WEB_SEARCH_HEADER = "x-web-search-key";

const safeEq = (expected, provided) => {
  if (typeof provided !== "string" || !provided) return false;
  const a = crypto.createHmac("sha256", "web-search-internal").update(expected).digest();
  const b = crypto.createHmac("sha256", "web-search-internal").update(provided).digest();
  return crypto.timingSafeEqual(a, b);
};

const safeReason = (reason) =>
  typeof reason === "string" && /^[a-z0-9_]{1,40}$/.test(reason) ? reason : "";

const cleanSourcesForResponse = (sources) =>
  (Array.isArray(sources) ? sources : []).slice(0, 5).flatMap((item) => {
    if (!item || typeof item !== "object") return [];
    if (typeof item.id !== "string" || typeof item.title !== "string" || typeof item.url !== "string") return [];
    return [
      {
        id: item.id.slice(0, 16),
        title: item.title.slice(0, 200),
        url: item.url.slice(0, 2048),
        snippet: typeof item.snippet === "string" ? item.snippet.slice(0, 900) : "",
      },
    ];
  });

/**
 * Регистрируется ДО глобального CORS и express.json({limit:"40mb"}):
 * без CORS-заголовков, с запретом Origin/Sec-Fetch-* и своим лимитом тела 16 КБ.
 */
export function registerWebSearchInternalRoute(app, deps = {}) {
  const searchWebImpl = deps.searchWeb;
  const boundProject = deps.project || "vibe-gpt";
  const getSecret = () =>
    deps.secret !== undefined
      ? String(deps.secret || "")
      : String(process.env.WEB_SEARCH_N8N_INTERNAL_SECRET || "").trim();
  const getStatsSecret = () =>
    deps.statsSecret !== undefined
      ? String(deps.statsSecret || "")
      : String(process.env.WEB_SEARCH_STATS_SECRET || "").trim() || getSecret();
  const isEntryEnabled = () => {
    if (typeof deps.isEntryEnabled === "function") return Boolean(deps.isEntryEnabled());
    if (deps.isEntryEnabled !== undefined) return Boolean(deps.isEntryEnabled);
    return String(process.env.WEB_SEARCH_VIBE_ENABLED || "").trim().toLowerCase() === "true";
  };

  const guard = (req, res, next) => {
    res.set("Cache-Control", "no-store");
    res.set("X-Content-Type-Options", "nosniff");
    res.set("Content-Security-Policy", "default-src 'none'");
    res.removeHeader("Access-Control-Allow-Origin");
    res.removeHeader("Access-Control-Allow-Credentials");
    res.removeHeader("Access-Control-Allow-Headers");
    res.removeHeader("Access-Control-Allow-Methods");
    res.removeHeader("Access-Control-Expose-Headers");

    if (req.get("Origin") || req.get("Sec-Fetch-Site")) {
      return res.status(403).json({ error: "browser_forbidden" });
    }
    if (req.method !== "POST") {
      res.set("Allow", "POST");
      return res.status(405).json({ error: "method_not_allowed" });
    }
    return next();
  };

  const makeAuth = (secretGetter) => (req, res, next) => {
    const expected = secretGetter();
    if (!expected) {
      return res.status(503).json({ status: "unavailable", sources: [], reason: "not_configured" });
    }
    const providedHeader = req.headers[INTERNAL_WEB_SEARCH_HEADER];
    if (Array.isArray(providedHeader) || !safeEq(expected, providedHeader)) {
      return res.status(401).json({ error: "unauthorized" });
    }
    return next();
  };
  const auth = makeAuth(getSecret);
  const statsAuth = makeAuth(getStatsSecret);

  const jsonError = (err, _req, res, next) => {
    if (res.headersSent) return next(err);
    const tooLarge = err?.type === "entity.too.large" || err?.status === 413;
    return res.status(tooLarge ? 413 : 400).json({
      status: "blocked",
      sources: [],
      reason: tooLarge ? "payload_too_large" : "invalid_json",
    });
  };

  const handler = async (req, res) => {
    if (!isEntryEnabled()) {
      return res.status(200).json({ status: "blocked", sources: [], reason: "flag_disabled" });
    }
    const body = req.body;
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return res.status(400).json({ status: "blocked", sources: [], reason: "invalid_request" });
    }
    if (typeof body.query !== "string") {
      return res.status(400).json({ status: "blocked", sources: [], reason: "invalid_request" });
    }
    if (typeof body.user_key !== "string" || !body.user_key.trim() || body.user_key.trim().length > 128) {
      return res.status(400).json({ status: "blocked", sources: [], reason: "invalid_request" });
    }
    let requestId = crypto.randomUUID();
    if (body.requestId !== undefined) {
      if (typeof body.requestId !== "string" || !/^[A-Za-z0-9:_-]{1,128}$/.test(body.requestId)) {
        return res.status(400).json({ status: "blocked", sources: [], reason: "invalid_request" });
      }
      requestId = body.requestId;
    }
    let region;
    if (body.region !== undefined && body.region !== null) {
      if (typeof body.region !== "string" && typeof body.region !== "number") {
        return res.status(400).json({ status: "blocked", sources: [], reason: "invalid_request" });
      }
      region = String(body.region);
    }

    const controller = new AbortController();
    const onClose = () => {
      if (!res.writableFinished) controller.abort();
    };
    res.on("close", onClose);

    try {
      if (typeof searchWebImpl !== "function") {
        return res.status(200).json({ status: "unavailable", sources: [], reason: "not_configured" });
      }
      const out = await searchWebImpl({
        query: body.query,
        ...(region !== undefined ? { region } : {}),
        requestId,
        project: boundProject, // строго серверная привязка: body.project не читается никогда
        signal: controller.signal,
        userKey: body.user_key.trim(),
      });
      const status = SEARCH_STATUSES.includes(out?.status) ? out.status : "unavailable";
      const reason = safeReason(out?.reason);
      return res.status(200).json({
        status,
        sources: status === "ok" ? cleanSourcesForResponse(out.sources) : [],
        latency_ms: Math.max(0, Math.round(Number(out?.latencyMs) || 0)),
        ...(reason ? { reason } : {}),
      });
    } catch {
      return res.status(200).json({ status: "unavailable", sources: [], reason: "adapter_error" });
    } finally {
      res.off("close", onClose);
    }
  };

  const statsGuard = (req, res, next) => {
    res.set("Cache-Control", "no-store");
    res.set("X-Content-Type-Options", "nosniff");
    res.removeHeader("Access-Control-Allow-Origin");
    res.removeHeader("Access-Control-Allow-Credentials");
    res.removeHeader("Access-Control-Allow-Headers");
    res.removeHeader("Access-Control-Allow-Methods");
    if (req.get("Origin") || req.get("Sec-Fetch-Site")) {
      return res.status(403).json({ error: "browser_forbidden" });
    }
    if (req.method !== "GET") {
      res.set("Allow", "GET");
      return res.status(405).json({ error: "method_not_allowed" });
    }
    return next();
  };

  const statsHandler = async (req, res) => {
    let projectFilter = null;
    if (req.query?.project !== undefined) {
      const p = String(req.query.project);
      if (!/^[a-z0-9][a-z0-9-]{0,39}$/.test(p)) {
        return res.status(400).json({ error: "invalid_project" });
      }
      projectFilter = p;
    }
    if (typeof searchWebImpl?.getProjectStats !== "function") {
      return res.status(503).json({ error: "stats_unavailable", projects: [] });
    }
    const out = await searchWebImpl.getProjectStats({ project: projectFilter });
    if (out?.error) return res.status(503).json({ error: String(out.error), projects: [] });
    return res.status(200).json({
      generated_at: new Date().toISOString(),
      currency: "RUB",
      scope: "search_provider_only",
      excludes: ["laozhang_llm_tokens"],
      projects: Array.isArray(out?.rows) ? out.rows : [],
    });
  };

  app.all(INTERNAL_WEB_SEARCH_STATS_PATH, statsGuard, statsAuth, statsHandler);

  app.all(
    INTERNAL_WEB_SEARCH_PATH,
    guard,
    auth,
    express.json({ limit: "16kb", strict: true }),
    jsonError,
    handler
  );
}

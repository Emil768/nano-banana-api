import { randomUUID } from "node:crypto";
import { NANO_BANANA_21 } from "./assistant-image-options.js";

const UUID = /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i;
const DEFAULT_SITE_IMAGE_OPTIONS = { model: NANO_BANANA_21, size: "1K", transparent: false };
// Сохраняем время для записи результата до истечения 20-минутной аренды в SQL.
const GENERATION_DEADLINE_MS = 19 * 60_000;

export function registerSiteImageRequests({
  app, requireChatId, supabase, usersTable, idColumn, balanceColumn, ensureUser, runImageGeneration,
}) {
  const accountColumns = {
    p_users_table: usersTable, p_id_column: idColumn, p_balance_column: balanceColumn,
  };

  const rpc = async (name, args) => {
    if (!supabase) throw new Error("Missing database");
    const { data, error } = await supabase.rpc(name, args).abortSignal(AbortSignal.timeout(8000));
    if (error) throw error;
    return data;
  };

  const receipt = args => rpc("site_image_receipt", args);
  const unavailable = res => res.status(503).json({ code: "GENERATION_STATUS_UNAVAILABLE" });
  const reply = (res, value) => {
    if (!value || value.status === "not_found") return res.status(404).json({ status: "not_found" });
    return res.status(value.status === "running" ? 202 : 200).json(value);
  };

  function prune() {
    void rpc("site_image_prune").catch(error =>
      console.warn("site image prune failed", error?.code));
  }
  if (supabase) setInterval(prune, 30 * 60_000).unref();

  async function complete(args, chatId, body, imageOptions) {
    const signal = AbortSignal.timeout(GENERATION_DEADLINE_MS);
    const run = await runImageGeneration(chatId, body, {
      deferCharge: true, signal, requestId: args.p_request, imageOptions,
    }).catch(() => ({ status: 500, body: { code: "GENERATION_INTERNAL", error: "Не удалось создать изображение." } }));
    let result = signal.aborted ? {
      status: 504, body: { code: "GENERATION_DEADLINE", error: "Генерация заняла слишком много времени. Баланс не списан." },
    } : run;
    if (result.status === 200) {
      const images = result.body.images?.slice(0, body.numberOfImages);
      result = images?.length
        ? { status: 200, body: { ...result.body, images, charged: images.length } }
        : { status: 502, body: { code: "EMPTY_IMAGE_RESULT", error: "Сервис не вернул изображение. Баланс не списан." } };
    }
    // Храним массив изображений один раз, без дублирующего base64 в imageData.
    const { imageData, details, errors, ...stored } = result.body;
    const finish = {
      ...args, ...accountColumns, p_status: result.status, p_result: stored,
      p_charge: result.status === 200 ? stored.charged : 0,
    };
    for (const delay of [0, 1000, 3000]) {
      if (delay) await new Promise(resolve => setTimeout(resolve, delay));
      try {
        const saved = await rpc("site_image_finish", finish);
        console.info("Site image receipt ready", {
          request_id: args.p_request, status: saved?.status, http_status: saved?.http_status,
          code: saved?.result?.code, fallback_tier: saved?.result?.fallbackTier,
        });
        return saved;
      } catch (error) {
        // Если коммит прошёл и ответ потерялся, RPC вернёт ту же квитанцию.
        if (delay === 3000) throw error;
        console.warn("site image finish retry", { request_id: args.p_request, code: error?.code });
      }
    }
  }

  app.get("/api/generate-image/requests/:id", requireChatId, async (req, res) => {
    res.set("Cache-Control", "no-store");
    if (!UUID.test(req.params.id)) return res.sendStatus(404);
    try {
      return reply(res, await receipt({ p_user: String(req.chatId), p_request: req.params.id }));
    } catch {
      return unavailable(res);
    }
  });

  async function submit(req, res, allowLegacy) {
    res.set("Cache-Control", "no-store");
    const { request_id: id, ...body } = req.body ?? {};
    const legacy = allowLegacy && id === undefined;
    if (!legacy && (typeof id !== "string" || !UUID.test(id))) {
      return res.status(400).json({ code: "INVALID_REQUEST_ID" });
    }
    const cost = Number(body.numberOfImages ?? 1);
    if (!Number.isSafeInteger(cost) || cost < 1 || cost > 2_147_483_647) {
      return res.status(422).json({ code: "INVALID_GENERATION_INPUT", error: "Некорректное количество изображений." });
    }
    const args = { p_user: String(req.chatId), p_request: legacy ? randomUUID() : id };
    try {
      const current = legacy ? null : await receipt(args);
      if (current) return reply(res, current);
      if (!await ensureUser(req.chatId)) return res.sendStatus(401);
      const start = await rpc("site_image_begin", { ...args, ...accountColumns, p_cost: cost });
      if (start.status !== "started") {
        if (legacy && start.result) return res.status(start.http_status).json(start.result);
        return reply(res, start);
      }

      const imageOptions = !allowLegacy && body.gptOnly !== true && body.transparentBackground !== true
        ? DEFAULT_SITE_IMAGE_OPTIONS
        : undefined;
      const job = complete(args, req.chatId, { ...body, numberOfImages: cost }, imageOptions);
      if (legacy) {
        const done = await job;
        if (!done?.result) return unavailable(res);
        const result = done.result;
        return res.status(done.http_status).json(result.images?.length
          ? { ...result, imageData: result.images[0].data }
          : result);
      }
      void job.catch(error => console.error("site image finish failed", {
        request_id: args.p_request, code: error?.code,
      }));
      return reply(res, { status: "running" });
    } catch (error) {
      console.warn("site image start failed", { request_id: args.p_request, code: error?.code });
      return unavailable(res);
    }
  }

  app.post("/api/generate-image/requests", requireChatId, (req, res) => submit(req, res, false));
  app.post("/api/generate-image", requireChatId, (req, res) => submit(req, res, true));
}

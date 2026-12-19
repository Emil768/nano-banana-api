import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { performance } from "node:perf_hooks";

const ENDPOINT = "/api/internal/http-stats";
const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
const MAX_PENDING = 10_000;
const BATCH_SIZE = 200;
const RETRY_MS = 5_000;
const ISO_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/;
const digest = value => createHash("sha256").update(value).digest();

// Only registered route templates are ever stored, including for errors before routing.
function routeTemplates(app) {
  return app.router.stack.flatMap(layer => {
    const path = layer.route?.path;
    if (typeof path !== "string") return [];
    const pattern = path.split("/").map(part => part.startsWith(":")
      ? "[^/]+" : part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("/");
    return [{ path, methods: layer.route.methods, pattern: new RegExp(`^${pattern}/?$`, "i") }];
  });

  return { flush };
}

export function installHttpStats(app, { supabase, token }) {
  const pending = [];
  let flushing;
  let retry;
  let templates;
  const expected = token ? digest(`Bearer ${token}`) : null;

  function flush() {
    if (!supabase || !pending.length) return Promise.resolve(true);
    if (flushing) return flushing;
    flushing = (async () => {
      while (pending.length) {
        const batch = pending.slice(0, BATCH_SIZE);
        try {
          const { error } = await supabase.from("http_request_metrics")
            .upsert(batch, { onConflict: "id", ignoreDuplicates: true })
            .abortSignal(AbortSignal.timeout(8000));
          if (error) throw error;
          pending.splice(0, batch.length);
        } catch {
          console.warn("HTTP metrics persistence failed; retry scheduled");
          if (!retry) retry = setTimeout(() => {
            retry = undefined;
            void flush();
          }, RETRY_MS).unref();
          return false;
        }
      }
      return true;
    })().finally(() => { flushing = undefined; });
    return flushing;
  }

  app.use((req, res, next) => {
    if (!supabase) return next();
    // Capture only anonymous route metadata, even for aborted uploads and 404s.
    const started = performance.now();
    const method = METHODS.has(req.method) ? req.method : "OTHER";
    templates ??= routeTemplates(app);
    const matching = templates.filter(route => route.pattern.test(req.path));
    const candidate = matching.find(route => route.methods[method.toLowerCase()]
      || (method === "HEAD" && route.methods.get));
    const route = candidate?.path ?? matching[0]?.path ?? "[unmatched]";
    let recorded = false;
    let socketTimedOut = false;
    const onSocketTimeout = () => { socketTimedOut = true; };
    // Observe the socket event without installing req/res timeout handlers, which
    // would change Node's automatic timeout handling.
    req.socket.once("timeout", onSocketTimeout);
    function record() {
      if (recorded) return;
      recorded = true;
      req.socket.removeListener("timeout", onSocketTimeout);
      const completed = res.writableFinished;
      const status = res.headersSent || completed ? res.statusCode : null;
      if (pending.length >= MAX_PENDING) {
        console.warn("HTTP metrics queue full; event dropped");
        return;
      }
      pending.push({
        id: randomUUID(),
        recorded_at: new Date().toISOString(),
        method,
        route: typeof req.route?.path === "string" && templates.some(item => item.path === req.route.path)
          ? req.route.path : route,
        status,
        interrupted: !completed,
        timed_out: socketTimedOut || status === 408 || status === 504,
        duration_ms: Math.round(performance.now() - started),
      });
      if (!retry) void flush();
    }
    res.once("finish", record);
    res.once("close", record);
    next();
  });

  app.get(ENDPOINT, async (req, res) => {
    res.set("Cache-Control", "no-store");
    if (!expected || !supabase) return res.sendStatus(503);
    const authorization = req.get("Authorization") || "";
    if (!timingSafeEqual(digest(authorization), expected)) {
      res.set("WWW-Authenticate", "Bearer");
      return res.sendStatus(401);
    }
    const { from, to } = req.query;
    if (typeof from !== "string" || typeof to !== "string" || !ISO_TIMESTAMP.test(from) || !ISO_TIMESTAMP.test(to)
      || !Number.isFinite(Date.parse(from)) || !Number.isFinite(Date.parse(to)) || Date.parse(from) >= Date.parse(to)) {
      return res.status(400).json({ error: "from and to must be ISO 8601 timestamps with timezone; from < to" });
    }
    try {
      if (!await flush()) return res.sendStatus(503);
      const { data, error } = await supabase.rpc("http_request_stats", {
        p_from: new Date(from).toISOString(), p_to: new Date(to).toISOString(),
      }).abortSignal(AbortSignal.timeout(15000));
      if (error) throw error;
      return res.json({ from: new Date(from).toISOString(), to: new Date(to).toISOString(), ...data });
    } catch {
      return res.sendStatus(503);
    }
  });

  return { flush };
}

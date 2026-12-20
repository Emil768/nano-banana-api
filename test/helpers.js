// Тестовые хелперы: чисто in-memory, без сети и без чтения .env.
import express from "express";
import http from "node:http";

export function createFakeSupabase() {
  const tables = {
    user_settings: [],
    assistant_conversations: [],
    assistant_messages: [],
    assistant_requests: [],
    assistant_limit_hits: [],
    web_search_quota_counters: [],
    web_search_attempts: [],
  };
  const autoIds = { assistant_conversations: 1, assistant_messages: 1, reminders: 1 };
  const storageFiles = new Map();

  const matchRow = (row, filters) =>
    filters.every(([kind, col, val]) => {
      if (kind === "eq") return row[col] === val || String(row[col]) === String(val);
      if (kind === "neq") return row[col] !== val;
      if (kind === "is") return val === null ? row[col] == null : row[col] === val;
      if (kind === "gte") return String(row[col] ?? "") >= String(val);
      if (kind === "gt") return row[col] !== null && row[col] !== undefined && (Number(row[col]) > Number(val) || String(row[col]) > String(val));
      if (kind === "in") return Array.isArray(val) && val.includes(row[col]);
      return true;
    });

  class QueryBuilder {
    constructor(table) {
      this.table = table;
      this.mode = "select";
      this.filters = [];
      this.orders = [];
      this.limitCount = null;
      this.returnData = false;
      this.patch = null;
    }
    _rows() {
      if (!tables[this.table]) tables[this.table] = [];
      return tables[this.table];
    }
    select() {
      if (this.mode !== "select") this.returnData = true;
      return this;
    }
    insert(values) {
      this.mode = "insert";
      this.patch = Array.isArray(values) ? values : [values];
      this.returnData = true;
      return this;
    }
    update(values) {
      this.mode = "update";
      this.patch = values;
      return this;
    }
    delete() {
      this.mode = "delete";
      return this;
    }
    eq(col, val) { this.filters.push(["eq", col, val]); return this; }
    neq(col, val) { this.filters.push(["neq", col, val]); return this; }
    is(col, val) { this.filters.push(["is", col, val]); return this; }
    gte(col, val) { this.filters.push(["gte", col, val]); return this; }
    gt(col, val) { this.filters.push(["gt", col, val]); return this; }
    in(col, val) { this.filters.push(["in", col, val]); return this; }
    or() { return this; }
    order(col, opts = {}) { this.orders.push([col, opts.ascending !== false]); return this; }
    limit(n) { this.limitCount = n; return this; }
    maybeSingle() {
      return Promise.resolve(this._exec()).then((res) => {
        if (res.error) return { data: null, error: res.error };
        const rows = Array.isArray(res.data) ? res.data : [];
        if (rows.length > 1) return { data: null, error: { message: "multiple rows" } };
        return { data: rows[0] ? { ...rows[0] } : null, error: null };
      });
    }
    then(onOk, onErr) {
      return Promise.resolve(this._exec()).then(onOk, onErr);
    }
    _exec() {
      try {
        const all = this._rows();
        if (this.mode === "insert") {
          const inserted = this.patch.map((item) => {
            const row = { ...item };
            if (row.id === undefined && autoIds[this.table]) row.id = autoIds[this.table]++;
            all.push(row);
            return { ...row };
          });
          return { data: this.returnData ? inserted : null, error: null };
        }
        const matched = all.filter((row) => matchRow(row, this.filters));
        if (this.mode === "update") {
          for (const row of matched) Object.assign(row, this.patch);
          return { data: this.returnData ? matched.map((r) => ({ ...r })) : null, error: null };
        }
        if (this.mode === "delete") {
          tables[this.table] = all.filter((row) => !matchRow(row, this.filters));
          return { data: matched.map((r) => ({ ...r })), error: null };
        }
        let rows = matched.map((r) => ({ ...r }));
        for (const [col, asc] of [...this.orders].reverse()) {
          rows.sort((a, b) => {
            const va = a[col] ?? "";
            const vb = b[col] ?? "";
            if (va === vb) return 0;
            return (va > vb ? 1 : -1) * (asc ? 1 : -1);
          });
        }
        if (this.limitCount !== null) rows = rows.slice(0, this.limitCount);
        return { data: rows, error: null };
      } catch (err) {
        return { data: null, error: { message: err.message } };
      }
    }
  }

  const nowIso = () => new Date().toISOString();

  async function rpc(name, args = {}) {
    if (name === "assistant_begin_request") {
      const reqRows = tables.assistant_requests.filter((r) => r.user_id === args.p_user);
      const same = reqRows.find((r) => r.request_id === args.p_request);
      if (same && same.result != null) return { data: { replayed: true, result: same.result }, error: null };
      const now = Date.now();
      const busy = reqRows.some((r) => r.result == null && Date.parse(r.lease_until) > now);
      if (busy) return { data: { busy: true }, error: null };
      tables.assistant_requests = tables.assistant_requests.filter(
        (r) => !(r.user_id === args.p_user && r.result == null)
      );
      tables.assistant_requests.push({
        user_id: args.p_user,
        request_id: args.p_request,
        attempt_id: args.p_attempt,
        lease_until: new Date(now + 30 * 60 * 1000).toISOString(),
        result: null,
        cancelled_at: null,
      });
      return { data: { started: true }, error: null };
    }

    if (name === "assistant_finish_request") {
      const row = tables.assistant_requests.find(
        (r) => r.user_id === args.p_user && r.request_id === args.p_request
      );
      if (!row || row.attempt_id !== args.p_attempt) return { data: { error: "EXPIRED" }, error: null };
      if (row.result != null) return { data: row.result, error: null };
      if (row.cancelled_at) return { data: { error: "CANCELLED" }, error: null };
      if (Date.parse(row.lease_until) <= Date.now()) return { data: { error: "EXPIRED" }, error: null };

      const user = tables[args.p_users_table].find(
        (u) => String(u[args.p_id_column]) === String(args.p_user)
      );
      if (!user) return { data: { error: "ACCOUNT_CHANGED" }, error: null };
      for (const [k, expectedVal] of Object.entries(args.p_expected || {})) {
        if (JSON.stringify(user[k] ?? null) !== JSON.stringify(expectedVal ?? null)) {
          return { data: { error: "ACCOUNT_CHANGED" }, error: null };
        }
      }
      let balance = Number(user[args.p_balance_column]) || 0;
      const imageCost = Number(args.p_image_cost) || 0;
      if (imageCost < 0 || (imageCost > 0 && balance < imageCost)) {
        return { data: { error: "INSUFFICIENT_BALANCE" }, error: null };
      }
      if (imageCost > 0) balance -= imageCost;
      Object.assign(user, args.p_usage || {});
      if (imageCost > 0) user[args.p_balance_column] = balance;

      let convId = args.p_conversation;
      let title = args.p_title;
      let created = false;
      if (convId == null) {
        convId = autoIds.assistant_conversations++;
        title = title || "";
        tables.assistant_conversations.push({
          id: convId, user_id: String(args.p_user), title,
          source: args.p_source || "web", created_at: nowIso(), updated_at: nowIso(),
          last_opened_at: null,
        });
        created = true;
      } else {
        const conv = tables.assistant_conversations.find(
          (c) => Number(c.id) === Number(convId) && String(c.user_id) === String(args.p_user)
        );
        if (!conv) return { data: { error: "NO_CONVERSATION" }, error: null };
        conv.updated_at = nowIso();
        title = conv.title;
      }

      const ids = {};
      const receipt = {};
      for (const item of args.p_messages || []) {
        const msgRow = {
          id: autoIds.assistant_messages++,
          conversation_id: convId,
          role: item.role,
          content: item.content ?? "",
          image_url: item.image_url ?? null,
          tool_name: item.tool_name ?? null,
          files: item.files ?? null,
          files_text: item.files_text ?? null,
          tokens_in: item.tokens_in || 0,
          tokens_out: item.tokens_out || 0,
          units: item.units || 0,
          cost_usd: item.cost_usd || 0,
          last_viewed_at: item.last_viewed_at || null,
          images_deleted_at: null,
          created_at: nowIso(),
          result_model: item.result_model || null,
          elapsed_ms: item.elapsed_ms || null,
        };
        tables.assistant_messages.push(msgRow);
        ids[msgRow.role] = msgRow.id;
        if (msgRow.role === "assistant") {
          Object.assign(receipt, {
            text_saved: (msgRow.content || "") !== "",
            model: item.result_model || null,
            elapsed_ms: msgRow.elapsed_ms || 0,
          });
        } else if (msgRow.role === "tool") {
          receipt.image_model = item.result_model || null;
        }
      }

      const response = {
        conversation_id: convId, title, balance, ids, created, ...receipt,
      };
      row.result = response;
      return { data: response, error: null };
    }

    if (name === "assistant_cancel_request") {
      for (const r of tables.assistant_requests) {
        if (r.user_id === args.p_user && r.request_id === args.p_request && r.result == null) {
          r.cancelled_at = nowIso();
        }
      }
      return { data: null, error: null };
    }

    if (name === "web_search_consume_quota") {
      const qRows = tables.web_search_quota_counters;
      const getCount = (scope, bucket) =>
        qRows.find((r) => r.scope === scope && r.bucket === bucket)?.count || 0;
      const bump = (scope, bucket) => {
        const row = qRows.find((r) => r.scope === scope && r.bucket === bucket);
        if (row) row.count += 1;
        else qRows.push({ scope, bucket, count: 1 });
      };
      const day = new Date().toLocaleDateString("en-CA", { timeZone: "Europe/Moscow" });
      const sessionMode = args.p_subject_scope === "session";
      const projectDayMode = args.p_project_scope === "day";
      const uScope = sessionMode ? "user_session" : "user_day";
      const pScope = projectDayMode ? "project_day" : "project_total";
      const uBucket = sessionMode
        ? `${args.p_project}:${args.p_subject_hash}`
        : `${args.p_project}:${args.p_subject_hash}:${day}`;
      const pBucket = projectDayMode ? `${args.p_project}:${day}` : args.p_project;
      const globalLimit = Number(args.p_global_total_limit);
      if (tables.web_search_attempts.some((r) => r.project === args.p_project && r.request_id === args.p_request_id)) {
        return { data: { allowed: false, reason: "duplicate_request" }, error: null };
      }
      if (getCount(uScope, uBucket) >= args.p_user_daily_limit) {
        return { data: { allowed: false, reason: sessionMode ? "quota_user_session" : "quota_user_daily" }, error: null };
      }
      const projectLimit = Number(args.p_project_total_limit);
      if (projectLimit > 0 && getCount(pScope, pBucket) >= projectLimit) {
        return { data: { allowed: false, reason: projectDayMode ? "quota_project_day" : "quota_project_total" }, error: null };
      }
      if (globalLimit > 0 && getCount("global_total", "pilot") >= globalLimit) {
        return { data: { allowed: false, reason: "quota_total" }, error: null };
      }
      bump(uScope, uBucket);
      if (projectLimit > 0) bump(pScope, pBucket);
      if (globalLimit > 0) bump("global_total", "pilot");
      tables.web_search_attempts.push({
        project: args.p_project,
        request_id: args.p_request_id,
        created_at: nowIso(),
        status: null,
        latency_ms: null,
        sources_count: 0,
        provider_called: false,
        cost_rub: 0,
        tariff_bucket: null,
        finished_at: null,
      });
      return { data: { allowed: true, reason: "ok" }, error: null };
    }

    if (name === "web_search_record_result") {
      const row = tables.web_search_attempts.find(
        (r) => r.project === args.p_project && r.request_id === args.p_request_id
      );
      if (row && row.finished_at == null) {
        row.status = args.p_status;
        row.latency_ms = args.p_latency_ms == null ? null : Math.max(0, args.p_latency_ms);
        row.sources_count = Math.max(0, Number(args.p_sources_count) || 0);
        row.provider_called = Boolean(args.p_provider_called);
        row.cost_rub = Math.max(0, Number(args.p_cost_rub) || 0);
        row.tariff_bucket = args.p_tariff_bucket ?? null;
        row.finished_at = nowIso();
      }
      return { data: { ok: true }, error: null };
    }

    if (name === "web_search_project_stats") {
      const list = tables.web_search_attempts.filter(
        (r) => !args.p_project || r.project === args.p_project
      );
      const projects = [...new Set(list.map((r) => r.project))].sort();
      const p95 = (vals) => {
        if (!vals.length) return null;
        const s = [...vals].sort((a, b) => a - b);
        const rank = 0.95 * (s.length - 1);
        const lo = Math.floor(rank);
        const hi = Math.ceil(rank);
        return Math.round((s[lo] + (rank - lo) * (s[hi] - s[lo])) * 10) / 10;
      };
      const data = projects.map((project) => {
        const rows = list.filter((r) => r.project === project);
        const latAll = rows.filter((r) => r.provider_called && r.latency_ms != null).map((r) => r.latency_ms);
        const latOk = rows
          .filter((r) => r.provider_called && r.status !== "timeout" && r.latency_ms != null)
          .map((r) => r.latency_ms);
        const cnt = (st) => rows.filter((r) => r.status === st).length;
        return {
          project,
          attempts: rows.length,
          provider_calls: rows.filter((r) => r.provider_called).length,
          unfinished_count: rows.filter((r) => r.status == null).length,
          ok_count: cnt("ok"),
          empty_count: cnt("empty"),
          timeout_count: cnt("timeout"),
          rate_limited_count: cnt("rate_limited"),
          unavailable_count: cnt("unavailable"),
          blocked_count: cnt("blocked"),
          avg_latency_ms: latAll.length ? Math.round((latAll.reduce((a, b) => a + b, 0) / latAll.length) * 10) / 10 : null,
          p95_latency_ms: p95(latOk),
          cost_rub: Number(rows.reduce((s, r) => s + Number(r.cost_rub || 0), 0).toFixed(4)),
        };
      });
      return { data, error: null };
    }

    return { data: null, error: { message: `unknown rpc: ${name}` } };
  }

  const storageApi = {
    from() {
      return {
        async upload(path, body) {
          storageFiles.set(path, Buffer.isBuffer(body) ? Buffer.from(body) : Buffer.from(body));
          return { data: { path }, error: null };
        },
        async download(path) {
          const buf = storageFiles.get(path);
          if (!buf) return { data: null, error: { message: "Object not found" } };
          return {
            data: {
              text: async () => buf.toString("utf8"),
              arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
            },
            error: null,
          };
        },
        async remove(paths) {
          for (const p of paths || []) storageFiles.delete(p);
          return { data: [], error: null };
        },
        async createSignedUrls(paths) {
          return {
            data: (paths || []).map((p) => ({
              path: p,
              signedUrl: `https://storage.test.local/sign/${encodeURIComponent(p)}`,
            })),
            error: null,
          };
        },
      };
    },
    async createBucket() {
      return { data: {}, error: null };
    },
  };

  return {
    tables,
    storageFiles,
    storage: storageApi,
    from: (table) => new QueryBuilder(table),
    rpc,
    findUser: (idCol, chatId) =>
      tables.user_settings.find((u) => String(u[idCol]) === String(chatId)) || null,
  };
}

export function buildLlmSse({ deltas = [], toolCalls = [], model = "test-model", usage = null, finishReason = null } = {}) {
  const lines = [];
  for (const text of deltas) {
    lines.push(`data: ${JSON.stringify({ model, choices: [{ delta: { content: text }, finish_reason: null }] })}\n\n`);
  }
  if (toolCalls.length) {
    lines.push(
      `data: ${JSON.stringify({
        model,
        choices: [
          {
            delta: {
              tool_calls: toolCalls.map((tc, i) => ({
                index: i,
                id: tc.id || `call_${i + 1}`,
                type: "function",
                function: { name: tc.name, arguments: tc.arguments || "{}" },
              })),
            },
            finish_reason: null,
          },
        ],
      })}\n\n`
    );
  }
  lines.push(
    `data: ${JSON.stringify({
      model,
      choices: [{ delta: {}, finish_reason: finishReason || (toolCalls.length ? "tool_calls" : "stop") }],
      ...(usage ? { usage } : {}),
    })}\n\n`
  );
  lines.push("data: [DONE]\n\n");
  return new Response(lines.join(""), {
    status: 200,
    headers: { "Content-Type": "text/event-stream; charset=utf-8" },
  });
}

export function parseSseText(text) {
  const events = [];
  for (const block of String(text || "").split(/\r?\n\r?\n/)) {
    if (!block.trim()) continue;
    let event = "message";
    const dataLines = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith("event:")) event = line.slice(6).trim();
      else if (line.startsWith("data:")) dataLines.push(line.slice(5).replace(/^ /, ""));
    }
    if (dataLines.length) {
      const raw = dataLines.join("\n");
      try {
        events.push({ event, data: JSON.parse(raw) });
      } catch {
        events.push({ event, data: raw });
      }
    }
  }
  return events;
}

export async function listenLoopback(app) {
  const server = http.createServer(app);
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const { port } = server.address();
  return {
    server,
    baseUrl: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

export function createBaseApp() {
  const app = express();
  app.use(express.json({ limit: "2mb" }));
  return app;
}

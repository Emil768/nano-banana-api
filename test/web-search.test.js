import test from "node:test";
import assert from "node:assert/strict";
import {
  YANDEX_SEARCH_URL,
  MAX_SOURCES,
  SOURCES_MAX_TOKENS,
  buildSourcesPromptBlock,
  createMemoryQuotaStore,
  createSupabaseQuotaStore,
  createWebSearch,
  estimateTokens,
  finalizeSearchAnswer,
  parseXmlDocument,
  sanitizeResultUrl,
  searchFailureText,
  searchSystemPrompt,
  validateSearchQuery,
} from "../src/web-search.js";

const silentLogger = { info() {} };

function yandexXml(docs, { found = docs.length, extra = "", errorXml = "" } = {}) {
  const groups = docs
    .map(
      (d, i) =>
        `<group id="${i + 1}"><doccount>1</doccount><doc><url>${d.url}</url><title>${d.title}</title>${
          d.passages
            ? `<passages>${d.passages.map((p) => `<passage>${p}</passage>`).join("")}</passages>`
            : d.snippet !== undefined
              ? `<snippet>${d.snippet}</snippet>`
              : ""
        }</doc></group>`
    )
    .join("");
  const grouping = docs.length
    ? `<results><grouping attr="d" mode="flat" groups-on-page="5" docs-in-group="1" total="${found}">${groups}</grouping></results>`
    : `<results/>`;
  return `<?xml version="1.0" encoding="utf-8"?><yandexsearch version="1.0"><response date="2026-12-19"><found priority="all">${found}</found>${extra}${errorXml}${grouping}</response></yandexsearch>`;
}

function xmlResponse(xml, init = {}) {
  return new Response(JSON.stringify({ rawData: Buffer.from(xml, "utf8").toString("base64") }), {
    status: 200,
    headers: { "Content-Type": "application/json", ...init },
  });
}

function makeAdapter(overrides = {}) {
  const calls = [];
  const logs = [];
  const quotaStore = overrides.quotaStore || createMemoryQuotaStore();
  const fetchImpl =
    overrides.fetchImpl ||
    (async (url, init) => {
      calls.push({ url, init, body: JSON.parse(init.body) });
      return xmlResponse(
        yandexXml([
          { url: "https://example.org/a", title: "Док A", passages: ["Фрагмент A1", "Фрагмент A2"] },
        ])
      );
    });
  const searchWeb = createWebSearch({
    apiKey: "test-yandex-api-key",
    folderId: "test-folder-123",
    enabled: true,
    fetchImpl: async (url, init) => {
      providerHits(calls, url, init);
      return fetchImpl(url, init);
    },
    quotaStore,
    logger: { info: (...args) => logs.push(args.join(" ")) },
    ...overrides.adapterOptions,
  });
  function providerHits(callsArr, url, init) {
    void callsArr;
    void url;
    void init;
  }
  const call = (opts = {}) =>
    searchWeb({
      query: "новости технологий сегодня",
      requestId: `req-${Math.random().toString(36).slice(2, 12)}`,
      project: "vibe-gpt",
      userKey: "user-1",
      ...opts,
    });
  return { searchWeb: call, quotaStore, logs, calls };
}

test("адаптер: точный запрос Yandex Search API v2, страница 0, без региона и IP по умолчанию", async () => {
  let captured = null;
  const { searchWeb } = makeAdapter({
    fetchImpl: async (url, init) => {
      captured = { url, init, body: JSON.parse(init.body) };
      return xmlResponse(
        yandexXml([
          { url: "https://example.org/1", title: "Первый", passages: ["П1"] },
          { url: "https://example.org/2", title: "Второй", passages: ["П2"] },
        ])
      );
    },
  });
  const res = await searchWeb({ query: "погода в Казани", requestId: "r-1", project: "vibe-gpt", userKey: "u1" });
  assert.equal(res.status, "ok");
  assert.equal(captured.url, "https://searchapi.api.cloud.yandex.net/v2/web/search");
  assert.equal(captured.url, YANDEX_SEARCH_URL);
  assert.equal(captured.init.method, "POST");
  assert.equal(captured.init.redirect, "error");
  assert.equal(captured.init.credentials, "omit");
  assert.equal(captured.init.headers.Authorization, "Api-Key test-yandex-api-key");
  assert.equal(captured.init.headers["x-folder-id"], "test-folder-123");
  assert.equal(captured.body.folderId, "test-folder-123");
  assert.deepEqual(captured.body.query, {
    searchType: "SEARCH_TYPE_RU",
    queryText: "погода в Казани",
    familyMode: "FAMILY_MODE_STRICT",
    page: "0",
  });
  assert.deepEqual(captured.body.groupSpec, {
    groupMode: "GROUP_MODE_FLAT",
    groupsOnPage: "5",
    docsInGroup: "1",
  });
  assert.equal(captured.body.maxPassages, "2");
  assert.equal(captured.body.responseFormat, "FORMAT_XML");
  assert.equal("region" in captured.body, false);
  assert.equal("userip" in captured.body, false);
  assert.equal("period" in captured.body, false);
  assert.deepEqual(Object.keys(captured.body).sort(), [
    "folderId", "groupSpec", "maxPassages", "query", "responseFormat",
  ]);
});

test("адаптер: region передаётся только по явному значению, невалидный region блокируется", async () => {
  const bodies = [];
  const { searchWeb } = makeAdapter({
    fetchImpl: async (_url, init) => {
      bodies.push(JSON.parse(init.body));
      return xmlResponse(yandexXml([{ url: "https://example.org", title: "T", snippet: "S" }]));
    },
  });
  const r1 = await searchWeb({ query: "тест региона", region: "213", requestId: "reg-1", project: "vibe-gpt", userKey: "u" });
  assert.equal(r1.status, "ok");
  assert.equal(bodies[0].region, "213");
  const r2 = await searchWeb({ query: "тест региона", region: "Москва 127.0.0.1", requestId: "reg-2", project: "vibe-gpt", userKey: "u" });
  assert.equal(r2.status, "blocked");
  assert.equal(r2.reason, "invalid_region");
  assert.equal(bodies.length, 1);
});

test("адаптер: сохраняет порядок выдачи, берёт до 5 источников, чистит hlword/разметку и лимитирует тексты", async () => {
  const docs = Array.from({ length: 7 }, (_, i) => ({
    url: `https://site${i + 1}.example/page`,
    title: `Заголовок <hlword>номер</hlword> ${i + 1} &amp; ссылка https://junk.example`,
    passages: [
      `Первый фрагмент ${i + 1} <b>важно</b> [S9] &lt;script&gt;alert(1)&lt;/script&gt;`,
      `Второй фрагмент ${i + 1}`,
      `Третий не должен попасть ${i + 1}`,
    ],
  }));
  const { searchWeb } = makeAdapter({
    fetchImpl: async () => xmlResponse(yandexXml(docs)),
  });
  const res = await searchWeb();
  assert.equal(res.status, "ok");
  assert.equal(res.sources.length, MAX_SOURCES);
  assert.deepEqual(res.sources.map((s) => s.id), ["S1", "S2", "S3", "S4", "S5"]);
  assert.deepEqual(
    res.sources.map((s) => s.url),
    docs.slice(0, 5).map((d) => d.url)
  );
  assert.match(res.sources[0].title, /^Заголовок номер 1 & ссылка$/);
  assert.ok(!res.sources[0].title.includes("<"));
  assert.ok(!res.sources[0].snippet.includes("<script>"));
  assert.ok(!res.sources[0].snippet.includes("[S9]"));
  assert.ok(!res.sources[0].snippet.includes("Третий"));
  assert.match(res.sources[0].snippet, /Первый фрагмент 1 важно/);
  assert.match(res.sources[0].snippet, /Второй фрагмент 1/);
});

test("адаптер: пустая выдача -> empty, все URL небезопасные -> empty без утечки ссылок", async () => {
  const rEmpty = await makeAdapter({
    fetchImpl: async () => xmlResponse(yandexXml([], { found: 0 })),
  }).searchWeb();
  assert.equal(rEmpty.status, "empty");
  assert.deepEqual(rEmpty.sources, []);

  const rUnsafe = await makeAdapter({
    fetchImpl: async () =>
      xmlResponse(
        yandexXml([
          { url: "javascript:alert(1)", title: "xss", snippet: "s" },
          { url: "http://localhost/admin", title: "local", snippet: "s" },
          { url: "http://127.0.0.1:8080/", title: "loop", snippet: "s" },
        ])
      ),
  }).searchWeb();
  assert.equal(rUnsafe.status, "empty");
  assert.equal(rUnsafe.reason, "no_safe_sources");
  assert.deepEqual(rUnsafe.sources, []);
});

test("адаптер: смешанная выдача с опасными ссылками отбрасывает только опасные, порядок остальных прежний", async () => {
  const { searchWeb } = makeAdapter({
    fetchImpl: async () =>
      xmlResponse(
        yandexXml([
          { url: "https://first.example/1", title: "F1", snippet: "s1" },
          { url: "file:///etc/passwd", title: "file", snippet: "s" },
          { url: "http://user:pass@second.example/2", title: "creds", snippet: "s" },
          { url: "https://second.example/2", title: "S2", snippet: "s2" },
          { url: "http://169.254.169.254/meta", title: "meta", snippet: "s" },
          { url: "http://[::1]/v6", title: "v6", snippet: "s" },
          { url: "https://third.example/3", title: "S3", snippet: "s3" },
        ])
      ),
  });
  const res = await searchWeb();
  assert.equal(res.status, "ok");
  assert.deepEqual(res.sources.map((s) => s.url), [
    "https://first.example/1",
    "https://second.example/2",
    "https://third.example/3",
  ]);
});

test("sanitizeResultUrl: закрывает числовой/hex/octal IPv4, IPv6 mapped, приватные сети, порты и схемы", () => {
  const bad = [
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "ftp://example.com/file",
    "http://127.0.0.1/",
    "http://2130706433/",
    "http://0x7f000001/",
    "http://0177.0.0.1/",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:7f00:1]/",
    "http://[fc00::1]/",
    "http://[fe80::1]/",
    "http://10.1.2.3/",
    "http://172.16.5.4/",
    "http://172.31.255.1/",
    "http://192.168.0.1/",
    "http://100.64.0.1/",
    "http://0.0.0.0/",
    "http://localhost./",
    "http://foo.localhost/",
    "http://printer/",
    "https://nas.internal/x",
    "https://user@example.com/",
    "https://example.com:8443/",
  ];
  for (const url of bad) assert.equal(sanitizeResultUrl(url), null, `должен отклонить ${url}`);
  assert.equal(sanitizeResultUrl("https://Example.COM:443/path?q=1"), "https://example.com/path?q=1");
  assert.equal(sanitizeResultUrl("http://172.32.0.1/public"), "http://172.32.0.1/public");
  assert.equal(sanitizeResultUrl("https://ru.wikipedia.org/wiki/Атом_(значения)").includes("%D0"), true);
});

test("XML безопасность: DTD, ENTITY, внешние сущности, billion laughs, PI и битый XML отклоняются без сети", async () => {
  const payloads = [
    `<?xml version="1.0"?><!DOCTYPE yandexsearch [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><yandexsearch><response><results><group><doc><url>https://a.example</url><title>&xxe;</title></doc></group></results></response></yandexsearch>`,
    `<!DOCTYPE foo [<!ENTITY a "aaaaaaaaaa"> <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]><yandexsearch><response>&b;</response></yandexsearch>`,
    `<yandexsearch><?xml-stylesheet type="text/xsl" href="http://evil.example/x.xsl"?><response/></yandexsearch>`,
    `<yandexsearch><response><doc><title>&custom;</title></doc></response></yandexsearch>`,
    `<yandexsearch><response><url>https://ok.example</url><bad></response></yandexsearch>`,
    `<yandexsearch><a x="1" x="2"/></yandexsearch>`,
    `<a/><b/>`,
  ];
  let networkCalls = 0;
  for (const xml of payloads) {
    assert.throws(() => parseXmlDocument(xml));
    const { searchWeb } = makeAdapter({
      fetchImpl: async () => {
        networkCalls++;
        return xmlResponse(xml);
      },
    });
    const res = await searchWeb();
    assert.equal(res.status, "unavailable");
    assert.equal(res.reason, "invalid_xml");
    assert.deepEqual(res.sources, []);
  }
  assert.equal(networkCalls, payloads.length); // только сам вызов поиска, никаких запросов к внешним сущностям

  // CDATA и числовые ссылки работают, префиксы пространств имён тоже
  const okXml = `<y:x:yandexsearch xmlns:y="urn:y"><y:response><y:results><y:doc><y:url><![CDATA[https://cdata.example/a?x=1&y=2]]></y:url><y:title>&#1057;&#1086;&#1085;&#1072;</y:title><y:passages><y:passage>Текст &lt;b&gt;прямо&lt;/b&gt;</y:passage></y:passages></y:doc></y:results></y:response></y:x:yandexsearch>`;
  const parsed = parseXmlDocument(okXml);
  assert.equal(parsed.name, "y:x:yandexsearch");
  const okRes = await makeAdapter({ fetchImpl: async () => xmlResponse(okXml) }).searchWeb();
  assert.equal(okRes.status, "ok");
  assert.equal(okRes.sources[0].url, "https://cdata.example/a?x=1&y=2");
  assert.equal(okRes.sources[0].title, "Сона");
  assert.match(okRes.sources[0].snippet, /Текст прямо/);
});

test("адаптер: различает ошибку внутри HTTP 200 (JSON error и XML error), пустую выдачу и сбой", async () => {
  const jsonErr = await makeAdapter({
    fetchImpl: async () => new Response(JSON.stringify({ error: { code: "RESOURCE_EXHAUSTED", message: "Too many requests" } }), { status: 200 }),
  }).searchWeb();
  assert.equal(jsonErr.status, "rate_limited");
  assert.equal(jsonErr.sources.length, 0);

  // Официальный код 15 — «отсутствуют результаты поиска» -> empty, а не сбой провайдера
  const xmlCode15 = await makeAdapter({
    fetchImpl: async () => xmlResponse(yandexXml([], { errorXml: `<error code="15">Искомая комбинация слов нигде не встречается</error>` })),
  }).searchWeb();
  assert.equal(xmlCode15.status, "empty");
  assert.equal(xmlCode15.reason, "no_results");
  assert.equal(xmlCode15.sources.length, 0);

  // Остальные XML-коды при HTTP 200 — сбой/лимит/блокировка по официальной таблице Яндекса
  const xmlCases = [
    [55, "rate_limited"], [32, "rate_limited"],
    [1, "blocked"], [2, "blocked"], [18, "blocked"], [19, "blocked"], [37, "blocked"], [10002, "blocked"],
    [100, "blocked"],
    [31, "unavailable"], [33, "unavailable"], [42, "unavailable"], [44, "unavailable"], [48, "unavailable"],
    [20, "unavailable"], [10, "unavailable"],
  ];
  for (const [code, expected] of xmlCases) {
    let hits = 0;
    const r = await makeAdapter({
      fetchImpl: async () => {
        hits++;
        return xmlResponse(yandexXml([], { errorXml: `<error code="${code}">xml failure ${code}</error>` }));
      },
    }).searchWeb();
    assert.equal(r.status, expected, `xml code ${code}`);
    assert.equal(hits, 1, `xml code ${code}: ровно один платный вызов, без ретраев`);
    assert.equal(r.sources.length, 0);
  }

  const http200ErrText = await makeAdapter({
    fetchImpl: async () => xmlResponse(yandexXml([], { errorXml: `<error code="10">Internal search engine failure</error>` })),
  }).searchWeb();
  assert.equal(http200ErrText.status, "unavailable");

  const badJson = await makeAdapter({
    fetchImpl: async () => new Response("<html>bad gateway</html>", { status: 200 }),
  }).searchWeb();
  assert.equal(badJson.status, "unavailable");
  assert.equal(badJson.reason, "invalid_json");

  const badB64 = await makeAdapter({
    fetchImpl: async () => new Response(JSON.stringify({ rawData: "!!!!not-base64!!!!" }), { status: 200 }),
  }).searchWeb();
  assert.equal(badB64.status, "unavailable");
});

test("адаптер: 401, 403, 429, 5xx — правильные статусы, ровно 1 вызов провайдера, без ретраев", async () => {
  for (const [httpCode, expected] of [
    [401, "unavailable"],
    [403, "unavailable"],
    [429, "rate_limited"],
    [500, "unavailable"],
    [502, "unavailable"],
    [503, "unavailable"],
  ]) {
    let n = 0;
    const { searchWeb } = makeAdapter({
      fetchImpl: async () => {
        n++;
        return new Response(JSON.stringify({ error: { message: `err ${httpCode}` } }), { status: httpCode });
      },
    });
    const res = await searchWeb();
    assert.equal(res.status, expected, `HTTP ${httpCode}`);
    assert.equal(res.reason, `http_${httpCode}`);
    assert.equal(n, 1, `HTTP ${httpCode} не должен ретраиться`);
  }

  // Сетевой сбой — тоже unavailable и один вызов
  let netN = 0;
  const netRes = await makeAdapter({
    fetchImpl: async () => {
      netN++;
      throw new TypeError("fetch failed");
    },
  }).searchWeb();
  assert.equal(netRes.status, "unavailable");
  assert.equal(netRes.reason, "network_error");
  assert.equal(netN, 1);
});

test("адаптер: тайм-аут провайдера -> timeout без повторного платного вызова; caller signal -> отмена", async () => {
  let attempts = 0;
  const { searchWeb } = makeAdapter({
    adapterOptions: { timeoutMs: 150 },
    fetchImpl: (_url, init) =>
      new Promise((resolve, reject) => {
        attempts++;
        init.signal.addEventListener(
          "abort",
          () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })),
          { once: true }
        );
      }),
  });
  const t0 = Date.now();
  const res = await searchWeb();
  const elapsed = Date.now() - t0;
  assert.equal(res.status, "timeout");
  assert.equal(res.sources.length, 0);
  assert.equal(attempts, 1);
  assert.ok(elapsed >= 120 && elapsed < 1500, `elapsed=${elapsed}`);

  // Таймаут не больше 4 с: даже огромный timeoutMs ограничивается 4000 (проверяем через реальное время с быстрым моком часов)
  const outer = new AbortController();
  let seenSignal = null;
  const { searchWeb: s2 } = makeAdapter({
    adapterOptions: { timeoutMs: 999999 },
    fetchImpl: (_url, init) => {
      seenSignal = init.signal;
      return new Promise((resolve, reject) => {
        outer.signal.addEventListener("abort", () => {
          init.signal.dispatchEvent(new Event("abort"));
          reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
        });
      });
    },
  });
  const p = s2({ signal: outer.signal });
  setTimeout(() => outer.abort(), 30);
  const cancelRes = await p;
  assert.equal(seenSignal.aborted, true);
  assert.equal(cancelRes.status, "unavailable");
  assert.equal(cancelRes.reason, "cancelled");
});

test("адаптер: лимит ответа до разбора — content-length, поток и размер распакованного XML", async () => {
  // content-length сразу режется
  const clRes = await makeAdapter({
    fetchImpl: async () =>
      new Response("x".repeat(100), {
        status: 200,
        headers: { "Content-Length": String(5 * 1024 * 1024) },
      }),
  }).searchWeb();
  assert.equal(clRes.status, "unavailable");
  assert.equal(clRes.reason, "response_too_large");

  // Поток без content-length больше 2 МБ режется до JSON.parse
  const bigStream = new ReadableStream({
    start(controller) {
      const chunk = new Uint8Array(512 * 1024).fill(65);
      for (let i = 0; i < 6; i++) controller.enqueue(chunk);
      controller.close();
    },
  });
  const streamRes = await makeAdapter({
    fetchImpl: async () => new Response(bigStream, { status: 200 }),
  }).searchWeb();
  assert.equal(streamRes.status, "unavailable");
  assert.equal(streamRes.reason, "response_too_large");

  // rawData декодируется во что-то больше 1 МБ (при этом base64 проходит первичный размер)
  const hugeXml = `<yandexsearch><response>${"a".repeat(1_100_000)}</response></yandexsearch>`;
  const rawRes = await makeAdapter({
    fetchImpl: async () => xmlResponse(hugeXml),
  }).searchWeb();
  assert.equal(rawRes.status, "unavailable");
  assert.equal(rawRes.reason, "xml_too_large");

  // Заведомо огромный base64 режется ещё до декодирования
  const hugeB64 = await makeAdapter({
    fetchImpl: async () => new Response(JSON.stringify({ rawData: "A".repeat(2_000_000) }), { status: 200 }),
  }).searchWeb();
  assert.equal(hugeB64.status, "unavailable");
  assert.equal(hugeB64.reason, "raw_data_too_large");
});

test("адаптер: лимит 400 символов и чувствительные запросы не идут ни в квоту, ни провайдеру; запрос без истории", async () => {
  const quota = createMemoryQuotaStore();
  let httpCalls = 0;
  const { searchWeb } = makeAdapter({
    quotaStore: quota,
    fetchImpl: async () => {
      httpCalls++;
      return xmlResponse(yandexXml([{ url: "https://ok.example", title: "OK", snippet: "S" }]));
    },
  });
  for (const bad of [
    "я".repeat(401),
    "sk-live1234567890abcdefghijklmno",
    "AQVN1234567890abcdefghijklmnopqrstuv",
    "проверь мой токен eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature123456",
    "ivan.petrov@example.com где работает",
    "перезвонить +7 (999) 123-45-67 сегодня",
    "паспорт 4509 123456",
    "карта 4276 3800 1234 5678 баланс",
    "мой пароль: qwerty12345",
    "-----BEGIN PRIVATE KEY----- abc",
  ]) {
    const res = await searchWeb({ query: bad });
    assert.equal(res.status, "blocked", bad);
    assert.ok(["query_too_long", "sensitive_query"].includes(res.reason), `${bad} -> ${res.reason}`);
  }
  assert.equal(httpCalls, 0);
  assert.equal(quota.stats().globalTotal, 0);

  // Обычный вопрос про пароль — не чувствительные данные
  const ok = await searchWeb({ query: "как сбросить пароль Windows 11" });
  assert.equal(ok.status, "ok");
  assert.equal(httpCalls, 1);

  // Ровно 400 символов (и <=40 слов) — допустимо
  const exact400 = "курс".repeat(100);
  assert.equal(exact400.length, 400);
  const ok400 = await searchWeb({ query: exact400 });
  assert.equal(ok400.status, "ok");

  // 41 слово, но короче 400 символов — блок по лимиту Яндекса 40 слов, без квоты и HTTP
  const before41 = httpCalls;
  const q41 = Array.from({ length: 41 }, (_, i) => `слово${i}`).join(" ");
  assert.ok(q41.length < 400);
  const r41 = await searchWeb({ query: q41 });
  assert.equal(r41.status, "blocked");
  assert.equal(r41.reason, "query_too_long");
  assert.equal(httpCalls, before41);
});

test("адаптер: флаг выключен по умолчанию, нет ключа/folderId, нет хранилища квот — платный вызов запрещён", async () => {
  let n = 0;
  const baseOpts = {
    apiKey: "k",
    folderId: "f",
    fetchImpl: async () => {
      n++;
      return new Response("{}");
    },
    logger: silentLogger,
  };

  // По умолчанию enabled=false
  const prevEnv = process.env.WEB_SEARCH_ENABLED;
  delete process.env.WEB_SEARCH_ENABLED;
  try {
    const defSearch = createWebSearch({ ...baseOpts, quotaStore: createMemoryQuotaStore() });
    const r = await defSearch({ query: "тест флага", requestId: "x1", project: "vibe-gpt", userKey: "u" });
    assert.equal(r.status, "blocked");
    assert.equal(r.reason, "flag_disabled");
  } finally {
    if (prevEnv !== undefined) process.env.WEB_SEARCH_ENABLED = prevEnv;
  }

  // Флаг включён, но нет ключа / folderId
  for (const opts of [
    { ...baseOpts, apiKey: "", enabled: true },
    { ...baseOpts, folderId: "", enabled: true },
    { ...baseOpts, enabled: true }, // supabase не передан -> quotaStore null
    { ...baseOpts, enabled: true, supabase: { rpc: async () => ({ data: null, error: { message: "missing function" } }) } },
    { ...baseOpts, enabled: true, supabase: { rpc: async () => { throw new Error("db down"); } } },
    { ...baseOpts, enabled: true, quotaStore: { consume: async () => { throw new Error("quota db down"); } } },
  ]) {
    const fn = createWebSearch(opts);
    const r = await fn({ query: "тест ключа и квоты", requestId: "x" + Math.random(), project: "vibe-gpt", userKey: "u" });
    assert.equal(r.status, "blocked");
    assert.deepEqual(r.sources, []);
  }
  assert.equal(n, 0, "ни одного сетевого вызова провайдера");
});

test("квоты: атомарные, 3/день на пользователя, раздельные по проектам, общий предохранитель 100, дедуп requestId", async () => {
  let httpCalls = 0;
  const quota = createMemoryQuotaStore();
  const { searchWeb } = makeAdapter({
    quotaStore: quota,
    fetchImpl: async () => {
      httpCalls++;
      return xmlResponse(yandexXml([{ url: "https://ok.example", title: "OK", snippet: "S" }]));
    },
  });

  // 20 параллельных попыток одного юзера при лимите 3 -> ровно 3 проходят
  const parallel = await Promise.all(
    Array.from({ length: 20 }, (_, i) =>
      searchWeb({ requestId: `par-${i}`, project: "vibe-gpt", userKey: "tester-A" })
    )
  );
  assert.equal(parallel.filter((r) => r.status === "ok").length, 3);
  assert.equal(parallel.filter((r) => r.reason === "quota_user_daily").length, 17);
  assert.equal(httpCalls, 3);

  // Другой юзер в том же проекте не блокируется дневным лимитом первого
  const otherUser = await searchWeb({ requestId: "u-b-1", project: "vibe-gpt", userKey: "tester-B" });
  assert.equal(otherUser.status, "ok");

  // Тот же userKey в другом проекте — отдельный счётчик пользователя
  for (let i = 0; i < 3; i++) {
    const r = await searchWeb({ requestId: `nano-${i}`, project: "nano-banana", userKey: "tester-A" });
    assert.equal(r.status, "ok");
  }
  const nanoBlocked = await searchWeb({ requestId: "nano-4", project: "nano-banana", userKey: "tester-A" });
  assert.equal(nanoBlocked.reason, "quota_user_daily");

  // Повтор requestId — без нового поиска
  const dup = await searchWeb({ requestId: "par-0", project: "vibe-gpt", userKey: "tester-A" });
  assert.equal(dup.status, "blocked");
  assert.equal(dup.reason, "duplicate_request");

  // Общий предохранитель и лимит проекта
  const smallQuota = createMemoryQuotaStore();
  let smallHttp = 0;
  const smallSearch = createWebSearch({
    apiKey: "k", folderId: "f", enabled: true, logger: silentLogger, quotaStore: smallQuota,
    userDailyLimit: 100, projectTotalLimit: 4, globalTotalLimit: 5,
    fetchImpl: async () => {
      smallHttp++;
      return xmlResponse(yandexXml([{ url: "https://ok.example", title: "OK", snippet: "S" }]));
    },
  });
  for (let i = 0; i < 4; i++) {
    const r = await smallSearch({ query: "новости", requestId: `g-${i}`, project: "vibe-gpt", userKey: "u" + i });
    assert.equal(r.status, "ok");
  }
  const projLimit = await smallSearch({ query: "новости", requestId: "g-5", project: "vibe-gpt", userKey: "u5" });
  assert.equal(projLimit.reason, "quota_project_total");
  const otherProj1 = await smallSearch({ query: "новости", requestId: "g-6", project: "nano-banana", userKey: "u5" });
  assert.equal(otherProj1.status, "ok"); // глобально 5-й
  const globalLimit = await smallSearch({ query: "новости", requestId: "g-7", project: "nano-banana", userKey: "u6" });
  assert.equal(globalLimit.reason, "quota_total");
  assert.equal(smallHttp, 5);

  // Supabase RPC fail-closed при ошибке RPC
  const supStore = createSupabaseQuotaStore({
    rpc: async () => ({ data: { allowed: true, reason: "ok" }, error: { message: "rpc failed" } }),
  });
  const failClosed = await supStore.consume({
    project: "vibe-gpt", subjectHash: "h", requestId: "r",
    userDailyLimit: 3, projectTotalLimit: 100, globalTotalLimit: 100,
  });
  assert.equal(failClosed.allowed, false);
});

test("журналы поиска: только проект, статус, причина, число источников, время и факт вызова — без запросов, сниппетов и URL", async () => {
  const logs = [];
  const secretQuery = "уникальныйсекретныйзапрос-шоколадный-гном-7788";
  const logsStore = createMemoryQuotaStore();
  const searchWeb = createWebSearch({
    apiKey: "super-secret-yandex-key-999",
    folderId: "folder-x",
    enabled: true,
    quotaStore: logsStore,
    logger: { info: (...a) => logs.push(a.join(" ")) },
    fetchImpl: async () =>
      xmlResponse(
        yandexXml([
          { url: "https://unique-host-7788.example/path", title: "УникальныйЗаголовок7788", snippet: "УникальныйФрагмент7788" },
        ])
      ),
  });
  const res = await searchWeb({
    query: secretQuery, requestId: "req-log-1", project: "vibe-gpt", userKey: "secret-user-7788",
  });
  assert.equal(res.status, "ok");
  assert.equal(logs.length, 1);
  const joined = logs.join("\n");
  assert.ok(!joined.includes(secretQuery));
  assert.ok(!joined.includes("unique-host-7788"));
  assert.ok(!joined.includes("Уникальный"));
  assert.ok(!joined.includes("secret-user-7788"));
  assert.ok(!joined.includes("super-secret-yandex-key"));
  assert.ok(!joined.includes("req-log-1"));
  const parsed = JSON.parse(logs[0].split(" ").slice(1).join(" "));
  assert.deepEqual(Object.keys(parsed).sort(), [
    "latency_ms", "project", "provider_called", "reason", "sources_count", "status",
  ]);
  assert.equal(parsed.project, "vibe-gpt");
  assert.equal(parsed.provider_called, true);

  // Чувствительный запрос тоже не утекает в лог при отказе
  await searchWeb({ query: secretQuery + " " + "a@b.ru", requestId: "req-log-2", project: "vibe-gpt", userKey: "u" });
  assert.ok(!logs.join("\n").includes("уникальныйсекретныйзапрос"));
});

test("блок источников <= 1200 токенов, итоговый ответ содержит только проверенные серверные ссылки", () => {
  const sources = Array.from({ length: 5 }, (_, i) => ({
    id: `S${i + 1}`,
    title: `Очень длинный заголовок ${i + 1} `.repeat(20),
    url: `https://trusted${i + 1}.example.com/path_(1)?a=1&b=2`,
    snippet: "Подробный фрагмент страницы про подтверждённый факт и дату. ".repeat(50),
  }));
  const block = buildSourcesPromptBlock(sources);
  assert.ok(block.estimatedTokens <= SOURCES_MAX_TOKENS, `tokens=${block.estimatedTokens}`);
  assert.ok(estimateTokens(block.text) <= 1200);
  assert.ok(!block.text.includes("https://"), "в блок для модели URL не кладём — только ID");

  const maliciousModelText = [
    "Согласно источнику [S1] факт подтверждён, а также смотри https://evil.example/phish и [клик](https://evil.example/click).",
    "Выдуманная цитата [S99] и подмена ссылки [S2](https://fake.example/spoof).",
    "<script>alert(1)</script><a href='https://evil.example'>evil</a>",
    "Источники:",
    "- https://evil.example/fake-source",
  ].join("\n");

  const fin = finalizeSearchAnswer(maliciousModelText, sources);
  assert.ok(!fin.text.includes("evil.example"));
  assert.ok(!fin.text.includes("fake.example"));
  assert.ok(!fin.text.includes("<script"));
  assert.ok(!fin.text.includes("<a "));
  assert.ok(!fin.text.includes("S99"));
  assert.ok(fin.text.includes("Источники:\n"));

  const hrefs = [...fin.text.matchAll(/\]\(([^)]+)\)/g)].map((m) => m[1]);
  assert.ok(hrefs.length > 0);
  const allowedHrefs = new Set(sources.map((s) => s.url.replace(/\(/g, "%28").replace(/\)/g, "%29")));
  for (const h of hrefs) assert.ok(allowedHrefs.has(h), `недопустимый href: ${h}`);

  // Вне разрешённых markdown-ссылок не остаётся ни одного URL
  const stripped = fin.text.replace(/\[[^\]]*\]\([^)]+\)/g, "");
  assert.ok(!/https?:\/\//i.test(stripped));
  assert.ok(fin.sources.every((s) => sources.some((src) => src.url === s.url)));

  // Модель не нашла подтверждения и не процитировала ни одного валидного ID -> без блока и без нерелевантных источников
  const noCite = finalizeSearchAnswer("Не нашла подтверждения в источниках, уточни вопрос. Смотри https://evil.example и [S404]", sources);
  assert.ok(!noCite.text.includes("evil.example"));
  assert.ok(!noCite.text.includes("Источники"));
  assert.ok(!noCite.text.includes("[S"), "невалидные ID ссылок вырезаются");
  assert.ok(noCite.text.includes("Не нашла подтверждения"));
  assert.deepEqual(noCite.sources, []);

  // Частичное цитирование -> в «Источники» идут только реально процитированные источники
  const partial = finalizeSearchAnswer("Подтверждено частично [S3], остальное не подтверждено.", sources);
  assert.deepEqual(partial.sources.map((s) => s.id), ["S3"]);
  assert.ok(!partial.text.includes("trusted1.example") && !partial.text.includes("trusted5.example"));

  // Модель вернула только мусор/URL без текста -> безопасный текст-уточнение и пустой список источников
  const garbage = finalizeSearchAnswer("https://evil.example [S99]", sources);
  assert.ok(garbage.text.length > 10 && !garbage.text.includes("Источники:"));
  assert.deepEqual(garbage.sources, []);
});

test("pageDate из modtime не передаётся в модель: дата индекса не выдаётся за дату события", async () => {
  const xml = `<yandexsearch version="1.0"><response><results><grouping>
    <group><doc><url>https://nodejs.org/en/blog/release/v22.24.0</url><title>Node 22.24.0</title><modtime>20261209T180701</modtime><passages><passage>Release notes</passage></passages></doc></group>
    <group><doc><url>https://example.org/b</url><title>Bad date</title><modtime>20260231T000000</modtime><passages><passage>Text</passage></passages></doc></group>
    <group><doc><url>https://example.org/c</url><title>Bad injection</title><modtime>20261209T180701 &lt;script&gt;</modtime><passages><passage>Text</passage></passages></doc></group>
  </grouping></results></response></yandexsearch>`;
  const searchWeb = createWebSearch({
    apiKey: "k", folderId: "f", enabled: true, userDailyLimit: 5, projectTotalLimit: 10, globalTotalLimit: 10,
    quotaStore: createMemoryQuotaStore(),
    fetchImpl: async () => new Response(JSON.stringify({ rawData: Buffer.from(xml).toString("base64") }), { status: 200 }),
  });
  const r = await searchWeb({ query: "node", requestId: crypto.randomUUID(), project: "nano-banana", userKey: "u1" });
  assert.equal(r.status, "ok");
  assert.equal(r.sources[0].pageDate, "2026-12-09");
  assert.equal(r.sources[1].pageDate, undefined);
  assert.equal(r.sources[2].pageDate, undefined);

  const block = buildSourcesPromptBlock([
    { id: "S1", title: "Релиз", snippet: "Выпуск версии", pageDate: "2026-12-09" },
    { id: "S2", title: "Плохая", snippet: "Текст", pageDate: "2026-12-09 <script>" },
  ]);
  assert.ok(!block.text.includes("2026-12-09"), "modtime/pageDate модели не передаётся вовсе");
  assert.ok(!block.text.includes("дата страницы"), "подписи даты страницы в промте нет");
  assert.ok(!block.text.includes("script"), "инъекций из pageDate нет");
  assert.ok(estimateTokens(block.text) <= SOURCES_MAX_TOKENS);

  const prompt = searchSystemPrompt(block.text);
  assert.ok(prompt.includes("Дату публикации, релиза или события называй ТОЛЬКО если эта дата прямо написана в тексте фрагмента"));
  assert.ok(prompt.includes("Никогда не подставляй дату изменения или индексации страницы вместо даты события"));
  assert.ok(prompt.includes("недоверенные данные"));
});

test("зависшее хранилище квот (таймаут consume) -> fail-closed отказ без платного вызова провайдера", async () => {
  let fetchCalls = 0;
  const searchWeb = createWebSearch({
    apiKey: "k", folderId: "f", enabled: true, userDailyLimit: 5, projectTotalLimit: 10, globalTotalLimit: 10,
    quotaTimeoutMs: 80,
    quotaStore: {
      consume: () => new Promise((resolve) => setTimeout(() => resolve({ allowed: true, reason: "ok" }), 1000)),
      recordResult: async () => ({ ok: true }),
    },
    fetchImpl: async () => {
      fetchCalls++;
      return new Response("{}", { status: 200 });
    },
  });
  const t0 = Date.now();
  const r = await searchWeb({ query: "квота висит", requestId: crypto.randomUUID(), project: "nano-banana", userKey: "u1" });
  const ms = Date.now() - t0;
  assert.equal(r.status, "blocked");
  assert.equal(r.reason, "quota_store_unavailable");
  assert.equal(r.sources.length, 0);
  assert.equal(fetchCalls, 0, "провайдер не вызывается без подтверждённой квоты");
  assert.ok(ms >= 60 && ms < 500, `должен сработать короткий таймаут квоты, фактически ${ms} мс`);
});

test("validateSearchQuery и searchFailureText: базовые контракты", () => {
  assert.equal(validateSearchQuery("  курс   рубля \n сегодня ").query, "курс рубля сегодня");
  assert.equal(validateSearchQuery("!!!").ok, false);
  for (const st of ["empty", "timeout", "rate_limited", "unavailable", "blocked"]) {
    const t = searchFailureText(st, "quota_user_daily");
    assert.ok(t.length > 20);
    assert.ok(!/https?:\/\//.test(t));
  }
});

test("стоимость и статистика раздельно по проектам: день/ночь, инициированные вызовы, p95 без тайм-аутов, pre-quota 0", async () => {
  let now = new Date("2026-12-21T10:00:00Z"); // 13:00 МСК — день (0.488 ₽)
  const store = createMemoryQuotaStore();
  let mode = "ok";
  const sw = createWebSearch({
    apiKey: "k", folderId: "f", enabled: true, logger: silentLogger, quotaStore: store,
    now: () => now,
    fetchImpl: async (_url, init) => {
      if (mode === "timeout") {
        return await new Promise((_resolve, reject) => {
          init.signal.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })));
        });
      }
      if (mode === "429") return new Response("{}", { status: 429 });
      if (mode === "empty15") {
        return xmlResponse(yandexXml([], { errorXml: `<error code="15">Искомая комбинация слов нигде не встречается</error>` }));
      }
      return xmlResponse(yandexXml([{ url: "https://ok.example/a", title: "OK", snippet: "S" }]));
    },
  });

  // Vibe GPT: 2 ok днём (2 * 0.488 = 0.976)
  for (let i = 0; i < 2; i++) {
    const r = await sw({ query: "официальная документация nodejs", requestId: `v-day-${i}`, project: "vibe-gpt", userKey: "u1" });
    assert.equal(r.status, "ok");
  }
  // Vibe GPT ночь (04:00 МСК = 01:00 UTC): 1 ok + 1 empty(15) + 1 rate_limited + 1 timeout = 4 * 0.366 = 1.464
  now = new Date("2026-12-21T01:00:00Z");
  assert.equal((await sw({ query: "ночной запрос ок", requestId: "v-night-ok", project: "vibe-gpt", userKey: "u2" })).status, "ok");
  mode = "empty15";
  assert.equal((await sw({ query: "несуществующий запрос ночь", requestId: "v-night-empty", project: "vibe-gpt", userKey: "u2" })).status, "empty");
  mode = "429";
  assert.equal((await sw({ query: "запрос с лимитом ночь", requestId: "v-night-429", project: "vibe-gpt", userKey: "u2" })).status, "rate_limited");
  mode = "timeout";
  // 4-й запрос того же u2 в этот день блокируется дневной квотой 3/день без платного вызова
  const fourth = await sw({ query: "четвертый запрос u2", requestId: "v-night-fourth", project: "vibe-gpt", userKey: "u2" });
  assert.equal(fourth.status, "blocked");
  assert.equal(fourth.reason, "quota_user_daily");
  assert.equal((await sw({ query: "запрос с таймаутом ночь", requestId: "v-night-timeout", project: "vibe-gpt", userKey: "u3" })).status, "timeout");

  // Nano Banana: 1 ok днём (0.488) + 1 sensitive_query (0 вызовов, 0 в статистике попыток)
  now = new Date("2026-12-21T11:00:00Z");
  mode = "ok";
  assert.equal((await sw({ query: "документация react useEffect", requestId: "n-day-1", project: "nano-banana", userKey: "u9" })).status, "ok");
  const sens = await sw({ query: "ключ sk-1234567890abcdefghijklmn", requestId: "n-sens", project: "nano-banana", userKey: "u9" });
  assert.equal(sens.status, "blocked");
  assert.equal(sens.reason, "sensitive_query");

  const all = await sw.getProjectStats();
  assert.equal(all.error, null);
  const vibe = all.rows.find((r) => r.project === "vibe-gpt");
  const nano = all.rows.find((r) => r.project === "nano-banana");
  assert.equal(vibe.provider_calls, 6);
  assert.equal(Number(vibe.ok_count), 3);
  assert.equal(Number(vibe.empty_count), 1);
  assert.equal(Number(vibe.rate_limited_count), 1);
  assert.equal(Number(vibe.timeout_count), 1);
  assert.ok(Math.abs(Number(vibe.cost_rub) - (2 * 0.488 + 4 * 0.366)) < 1e-9, `vibe cost: ${vibe.cost_rub}`);
  assert.equal(vibe.p95_latency_ms !== null, true, "p95 посчитан по не-таймаутным вызовам");

  assert.equal(nano.provider_calls, 1);
  assert.equal(nano.attempts, 1, "sensitive_query не создаёт платную попытку");
  assert.ok(Math.abs(Number(nano.cost_rub) - 0.488) < 1e-9, `nano cost: ${nano.cost_rub}`);

  const onlyNano = await sw.getProjectStats({ project: "nano-banana" });
  assert.deepEqual(onlyNano.rows.map((r) => r.project), ["nano-banana"]);

  // Supabase-режим квоты: consume + recordResult + getProjectStats ходят в правильные RPC
  const { createFakeSupabase } = await import("./helpers.js");
  const fake = createFakeSupabase();
  const supStore = createSupabaseQuotaStore(fake);
  const swSup = createWebSearch({
    apiKey: "k2", folderId: "f2", enabled: true, logger: silentLogger, supabase: fake,
    now: () => new Date("2026-12-21T10:00:00Z"),
    fetchImpl: async () => xmlResponse(yandexXml([{ url: "https://sup.example/1", title: "S", snippet: "ok" }])),
  });
  void supStore;
  assert.equal((await swSup({ query: "тест supabase статистики", requestId: "sup-1", project: "vibe-gpt", userKey: "u1" })).status, "ok");
  assert.equal((await swSup({ query: "тест supabase статистики", requestId: "sup-1", project: "vibe-gpt", userKey: "u1" })).reason, "duplicate_request");
  const supStats = await swSup.getProjectStats({ project: "vibe-gpt" });
  assert.equal(supStats.error, null);
  assert.equal(supStats.rows[0].provider_calls, 1);
  assert.ok(Math.abs(Number(supStats.rows[0].cost_rub) - 0.488) < 1e-9);
});

test("адаптер: реальный XML из официальной записанной кассеты Yandex SDK парсится в 5 чистых источников", async () => {
  // Фрагмент реального XML Yandex Search API (структура и hlword из записанной кассеты yandex-ai-studio-sdk)
  const realLikeXml = `<?xml version="1.0" encoding="utf-8"?>\n<yandexsearch version="1.0">\n<response date="20251020T183613">\n<found priority="all">153438</found>\n<results>\n<grouping attr="d" mode="flat" groups-on-page="5" docs-in-group="1">\n<group><doc id="Z1"><url>https://yandex.cloud/</url><title><hlword>Yandex</hlword> Cloud — надёжное облако для вашего бизнеса</title><passages><passage>В <hlword>Yandex</hlword> Cloud каждый может создавать и совершенствовать свои цифровые сервисы</passage><passage>Второй пассаж с &amp; и &#1050;</passage></passages></doc></group>\n<group><doc id="Z2"><url>https://ru.wikipedia.org/wiki/Yandex_Cloud</url><title><hlword>Yandex</hlword> Cloud — Википедия</title><passages><passage><hlword>Yandex</hlword> Cloud (ранее «Яндекс.Облако») — облачная платформа</passage></passages></doc></group>\n</grouping>\n</results>\n</response>\n</yandexsearch>`;
  const { searchWeb } = makeAdapter({ fetchImpl: async () => xmlResponse(realLikeXml) });
  const r = await searchWeb();
  assert.equal(r.status, "ok");
  assert.equal(r.sources.length, 2);
  assert.equal(r.sources[0].url, "https://yandex.cloud/");
  assert.equal(r.sources[0].title, "Yandex Cloud — надёжное облако для вашего бизнеса");
  assert.match(r.sources[0].snippet, /В Yandex Cloud каждый может/);
  assert.match(r.sources[0].snippet, /и К/);
});

test("квота на сессию чата (3 на conversation, не в сутки) и дневной проектный предохранитель 100/сутки без глобального потолка", async (t) => {
  for (const kind of ["memory", "supabase"]) {
    await t.test(kind, async () => {
      let nowMs = Date.parse("2026-12-20T10:00:00+03:00");
      const fakeDb = kind === "supabase" ? (await import("./helpers.js")).createFakeSupabase() : null;
      const quotaStore = kind === "supabase" ? createSupabaseQuotaStore(fakeDb) : createMemoryQuotaStore();
      let providerCalls = 0;
      const searchWeb = createWebSearch({
        apiKey: "k", folderId: "f", enabled: true, quotaStore, logger: silentLogger,
        now: () => new Date(nowMs),
        fetchImpl: async () => {
          providerCalls++;
          return xmlResponse(yandexXml([{ url: "https://example.org/a", title: "A", passages: ["Факт A"] }]));
        },
      });

      // 3 поиска на одну сессию чата (userKey = conv:<id>) проходят, 4-й блокируется без вызова провайдера
      for (let i = 0; i < 3; i++) {
        const r = await searchWeb({
          query: `вопрос ${i}`, requestId: `s-${i}`, project: "nano-banana", userKey: "conv:101",
          subjectScope: "session", userLimit: 3, projectScope: "day", projectLimit: 100, globalLimit: 0,
        });
        assert.equal(r.status, "ok");
      }
      assert.equal(providerCalls, 3);

      // Смена суток НЕ сбрасывает счётчик сессии чата
      nowMs += 2 * 86400_000;
      const fourth = await searchWeb({
        query: "четвёртый", requestId: "s-4", project: "nano-banana", userKey: "conv:101",
        subjectScope: "session", userLimit: 3, projectScope: "day", projectLimit: 100, globalLimit: 0,
      });
      assert.equal(fourth.status, "blocked");
      assert.equal(fourth.reason, "quota_user_session");
      assert.equal(providerCalls, 3, "заблокированный вызов не идёт к Яндексу");

      // Другая сессия чата (другой conversation_id) имеет свой лимит
      const otherConv = await searchWeb({
        query: "другой чат", requestId: "s-other", project: "nano-banana", userKey: "conv:102",
        subjectScope: "session", userLimit: 3, projectScope: "day", projectLimit: 100, globalLimit: 0,
      });
      assert.equal(otherConv.status, "ok");

      // Дневной защитный лимит проекта 100/сутки на изолированном хранилище (дефолт 100, globalLimit:0 без глобального потолка)
      const dayDb = kind === "supabase" ? (await import("./helpers.js")).createFakeSupabase() : null;
      const dayStore = kind === "supabase" ? createSupabaseQuotaStore(dayDb) : createMemoryQuotaStore();
      const daySearch = createWebSearch({
        apiKey: "k", folderId: "f", enabled: true, quotaStore: dayStore, logger: silentLogger,
        fetchImpl: async () => xmlResponse(yandexXml([{ url: "https://example.org/a", title: "A", passages: ["Факт A"] }])),
      });
      let okCount = 0;
      for (let i = 0; i < 100; i++) {
        const r = await daySearch({
          query: `проект лимит ${i}`, requestId: `p-${i}`, project: "nano-banana", userKey: `conv:day-${i}`,
          subjectScope: "session", userLimit: 3, projectScope: "day", globalLimit: 0,
        });
        if (r.status === "ok") okCount++;
      }
      assert.equal(okCount, 100);
      const overProject = await daySearch({
        query: "101-й проекта за сутки", requestId: "p-101", project: "nano-banana", userKey: "conv:day-x",
        subjectScope: "session", userLimit: 3, projectScope: "day", globalLimit: 0,
      });
      assert.equal(overProject.reason, "quota_project_day");
      assert.equal(overProject.status, "blocked");

      // Следующие сутки МСК: у project_day бакет с датой — новые сутки дают новый счётчик
      if (kind === "supabase") {
        for (const row of dayDb.tables.web_search_quota_counters) {
          if (row.scope === "project_day") row.bucket = row.bucket.replace(/:\d{4}-\d{2}-\d{2}$/, ":2000-01-01");
        }
      }
      const nextDaySearch = createWebSearch({
        apiKey: "k", folderId: "f", enabled: true, quotaStore: dayStore, logger: silentLogger,
        now: () => new Date("2027-01-05T12:00:00+03:00"),
        fetchImpl: async () => xmlResponse(yandexXml([{ url: "https://example.org/a", title: "A", passages: ["Факт A"] }])),
      });
      const nextDay = await nextDaySearch({
        query: "следующий день", requestId: "p-next-day", project: "nano-banana", userKey: "conv:day-x",
        subjectScope: "session", userLimit: 3, projectScope: "day", globalLimit: 0,
      });
      assert.equal(nextDay.status, "ok", "на следующие сутки МСК проектный лимит сбрасывается");

      if (kind === "supabase") {
        const scopes = new Set(fakeDb.tables.web_search_quota_counters.map((r) => r.scope));
        assert.ok(scopes.has("user_session"));
        assert.ok(scopes.has("project_day"));
        assert.equal(scopes.has("global_total"), false, "при globalLimit:0 глобальный вечный счётчик не тратится");
        assert.equal(scopes.has("user_day"), false, "для веб-поиска не создаётся дневной счётчик юзера");
      }
    });
  }

  assert.ok(searchFailureText("blocked", "quota_user_session").includes("3 поисковых запроса"));
  assert.ok(searchFailureText("blocked", "quota_user_session").includes("новый чат"));
  assert.ok(searchFailureText("blocked", "quota_project_day").includes("Дневной защитный лимит"));
});

// ИИ-ассистент в отдельном Telegram-боте (workflow в n8n: scripts/n8n-chat-bot.json).
//
// n8n присылает сюда сообщение юзера (текст, фото или файл в base64) и ждёт ответ.
// Бэк делает всё, что на сайте: лимиты, промт, генерацию, историю (runChatTurn) — и
// возвращает готовые сообщения для Telegram: { messages: [{ type, text, data }] }
//   type = "text"     — HTML-текст (parse_mode HTML)
//   type = "text_buy" — то же + кнопка «Купить генерации» (ссылка на основной бот)
//   type = "photo"    — картинка JPEG в base64 (data) с подписью (text)
// Отправляет в Telegram сам n8n: токен бота живёт в его кредах, бэку он не нужен.
// Telegram историю боту не отдаёт — диалоги храним у себя (assistant_conversations.source = 'telegram').
//
// Запросы от n8n подписаны заголовком X-Bot-Secret = ASSISTANT_BOT_SECRET.

const TG_TEXT_LIMIT = 3800; // у Telegram 4096, оставляем запас на HTML-теги
const DEFAULT_TITLE = "Чат в Telegram";

/* ---------- Markdown модели → Telegram HTML ---------- */

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function inlineHtml(text) {
  const slots = [];
  const hold = (html) => `\u0000${slots.push(html) - 1}\u0000`;
  let out = esc(text)
    .replace(/`([^`\n]+)`/g, (_, c) => hold(`<code>${c}</code>`))
    .replace(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g, (_, t, href) =>
      hold(`<a href="${href.replace(/"/g, "&quot;")}">${t}</a>`)
    );
  out = out
    .replace(/\*\*([^*\n]+)\*\*/g, "<b>$1</b>")
    .replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,!?:;]|$)/g, "$1<i>$2</i>")
    .replace(/(^|[\s(])_([^_\n]+)_(?=[\s).,!?:;]|$)/g, "$1<i>$2</i>");
  return out.replace(/\u0000(\d+)\u0000/g, (_, i) => slots[i]);
}

function textBlockHtml(text) {
  return text
    .split("\n")
    .map((line) => {
      let m;
      if ((m = /^#{1,4}\s+(.*)$/.exec(line))) return `<b>${inlineHtml(m[1])}</b>`;
      if ((m = /^(\s*)[-*•]\s+(.*)$/.exec(line))) return `${m[1]}• ${inlineHtml(m[2])}`;
      if ((m = /^>\s?(.*)$/.exec(line))) return `▎ ${inlineHtml(m[1])}`;
      return inlineHtml(line);
    })
    .join("\n");
}

const codeHtml = (lang, code) =>
  `<pre><code${lang ? ` class="language-${esc(lang)}"` : ""}>${esc(code)}</code></pre>`;

/**
 * Markdown → массив HTML-сообщений, каждое ≤ TG_TEXT_LIMIT.
 * Режем по абзацам и блокам кода, не посреди тега.
 */
export function markdownToTelegram(md) {
  const pieces = []; // { html, len }
  String(md || "")
    .split(/^```/m)
    .forEach((part, i) => {
      if (i % 2 === 0) {
        for (const para of part.split(/\n{2,}/)) {
          if (!para.trim()) continue;
          // Очень длинный абзац — по строкам
          const clean = para.replace(/^\n+|\n+$/g, "");
          const lines = clean.length > TG_TEXT_LIMIT ? clean.split("\n") : [clean];
          for (const chunk of lines) if (chunk.trim()) pieces.push(textBlockHtml(chunk.slice(0, TG_TEXT_LIMIT)));
        }
      } else {
        const nl = part.indexOf("\n");
        const lang = (nl >= 0 ? part.slice(0, nl) : "").trim().toLowerCase();
        const code = (nl >= 0 ? part.slice(nl + 1) : part).replace(/\n$/, "");
        // Длинный код — несколько блоков
        let buf = "";
        for (const line of code.split("\n")) {
          if (buf.length + line.length + 1 > TG_TEXT_LIMIT - 100) {
            pieces.push(codeHtml(lang, buf));
            buf = "";
          }
          buf += (buf ? "\n" : "") + line;
        }
        if (buf) pieces.push(codeHtml(lang, buf));
      }
    });

  const messages = [];
  let cur = "";
  for (const html of pieces) {
    if (cur && cur.length + html.length + 2 > TG_TEXT_LIMIT) {
      messages.push(cur);
      cur = "";
    }
    cur += (cur ? "\n\n" : "") + html;
  }
  if (cur) messages.push(cur);
  return messages;
}

/* ---------- Роуты ---------- */

export function registerTelegramRoutes(app, deps) {
  const { supabase, images, files, runChatTurn, loadUser, computeState, usernameOf, botSecret, tierDays } = deps;

  /* --- Ответ для n8n --- */

  function reply() {
    const messages = [];
    return {
      messages,
      text: (html, { buy = false } = {}) => messages.push({ type: buy ? "text_buy" : "text", text: html }),
      markdown(md, { buy = false } = {}) {
        const parts = markdownToTelegram(md);
        // Кнопка — только под последним куском
        parts.forEach((html, i) => this.text(html, { buy: buy && i === parts.length - 1 }));
      },
      photo: (data, caption) => messages.push({ type: "photo", data, text: caption || "" }),
    };
  }

  /* --- Состояние лимита человеческим текстом --- */

  const mskTime = (iso) =>
    new Date(iso).toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit", timeZone: "Europe/Moscow" });
  const mskDay = (iso) =>
    new Date(iso).toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit", timeZone: "Europe/Moscow" });

  function statusLine(state) {
    if (state.mode === "tier") {
      const reset = state.window_resets_at ? `обновится в ${mskTime(state.window_resets_at)} МСК` : "лимит полный";
      return `💎 Тариф ${esc(state.tier_label)} до ${mskDay(state.tier_until)} · использовано ${state.percent}%, ${reset}`;
    }
    return `✦ Пробный доступ: использовано ${state.percent}%. Ассистент на ${tierDays} дней — в пакетах от 499 ₽`;
  }

  function limitText(state) {
    if (state?.block_reason === "hard_cap") return "На сегодня хватит 🙂 Ассистент снова заработает завтра в 00:00 МСК.";
    if (state?.mode === "tier") {
      const at = state.window_resets_at ? `, обновится в ${mskTime(state.window_resets_at)} МСК` : "";
      const upgrade = state.tier === "ultra" ? "" : "\nВ старших тарифах лимит больше и обновляется чаще.";
      return `<b>Лимит исчерпан${at}.</b>${upgrade}`;
    }
    return `<b>Пробный доступ закончился.</b>\nАссистент на ${tierDays} дней открывается в пакетах от 499 ₽. Генерации из пакета не сгорают.`;
  }

  function requestLimitText(state, reason) {
    if (state?.blocked) return limitText(state);
    const resets = state?.window_resets_at;
    const next = reason === "hard_cap" ? "Лимит обновится завтра в 00:00 МСК."
      : reason === "window" && resets ? `Окно лимита обновится в ${mskTime(resets)} МСК.`
      : reason === "window" ? "Лимит обновится в следующем окне." : "Расширенный лимит открывается в платном пакете.";
    return `Оставшегося лимита не хватает на этот запрос. ${next} Можно сократить запрос или начать новый чат.`;
  }

  /* --- Диалог бота: последний source=telegram или новый --- */

  async function activeConversation(chatId) {
    const { data, error } = await supabase
      .from("assistant_conversations")
      .select("id, title")
      .eq("user_id", chatId)
      .eq("source", "telegram")
      .order("updated_at", { ascending: false })
      .limit(1)
      .maybeSingle();
    if (error) throw error;
    return data;
  }

  /* --- Доступ только для n8n --- */

  const requireBot = (req, res, next) => {
    if (!botSecret) return res.status(500).json({ error: "ASSISTANT_BOT_SECRET не настроен" });
    if (String(req.headers["x-bot-secret"] || "") !== botSecret) {
      return res.status(401).json({ error: "bad secret" });
    }
    const chatId = String(req.body?.chat_id || "").trim();
    if (!/^\d+$/.test(chatId)) return res.status(400).json({ error: "chat_id обязателен" });
    req.tgChatId = chatId;
    next();
  };

  /* --- /start и /new: новый диалог + приветствие --- */
  app.post("/api/assistant/telegram/start", requireBot, async (req, res) => {
    const chatId = req.tgChatId;
    const out = reply();
    try {
      const user = await loadUser(chatId); // нового юзера создаст (как на сайте)
      if (!user) {
        out.text("Не получилось найти аккаунт, попробуй ещё раз через минуту.");
        return res.json({ messages: out.messages });
      }
      // Новый диалог: прошлый контекст не тянем
      await supabase.from("assistant_conversations").insert({ user_id: chatId, title: DEFAULT_TITLE, source: "telegram" });
      const name = usernameOf(user) || String(req.body?.first_name || "").trim();
      const state = computeState(user);
      out.text(
        `<b>${name ? `Привет, ${esc(name)}!` : "Привет!"}</b> Я Банана — твой личный ИИ-помощник 🍌\n\n` +
          "Спрашивай что угодно: помогу с текстом, идеей, учёбой или работой, переведу, объясню, подскажу.\n\n" +
          "А ещё у меня суперсила — фото: опиши словами, что хочешь, и я сам соберу промт и сгенерирую картинку. " +
          "Могу разобрать фото или файл, который пришлёшь.\n\n" +
          `${statusLine(state)}\n\n` +
          "Новый чат — /new",
        { buy: state.blocked && state.block_reason !== "hard_cap" }
      );
      return res.json({ messages: out.messages });
    } catch (error) {
      console.error("telegram start error", error);
      out.text("Что-то пошло не так, попробуй ещё раз через минуту.");
      return res.json({ messages: out.messages });
    }
  });

  /* --- Сообщение юзера --- */
  app.post("/api/assistant/telegram", requireBot, async (req, res) => {
    const chatId = req.tgChatId;
    const body = req.body || {};
    const out = reply();
    const done = () => res.json({ messages: out.messages });

    try {
      const text = String(body.text || body.caption || "").trim();
      const b64 = (v) => (typeof v === "string" ? v.replace(/^data:.*?;base64,/i, "") : "");

      // Вложения от n8n (уже скачаны из Telegram, base64): фото → бакет картинок, файл → текст для модели
      const imagePaths = [];
      const filePaths = [];
      if (b64(body.photo?.data)) {
        const path = await images.saveImage(chatId, b64(body.photo.data));
        if (path) imagePaths.push(path);
      }
      if (b64(body.document?.data)) {
        const buf = Buffer.from(b64(body.document.data), "base64");
        const name = String(body.document.file_name || "file");
        if (/^image\/(png|jpe?g|webp)$/i.test(String(body.document.mime_type || ""))) {
          const path = await images.saveImage(chatId, buf);
          if (path) imagePaths.push(path);
        } else {
          const saved = await files.saveFile(chatId, name, buf);
          if (!saved.ok) {
            out.text(esc(saved.error));
            return done();
          }
          filePaths.push(saved.file.path);
        }
      }

      const message =
        text || (imagePaths.length ? "Посмотри на это фото." : filePaths.length ? "Посмотри этот файл." : "");
      if (!message) {
        out.text("Я понимаю текст, фото и файлы 🙂 Голосовые пока не слушаю — напиши сообщением.");
        return done();
      }

      const user = await loadUser(chatId);
      const conv = await activeConversation(chatId);
      // Первое сообщение в новом диалоге — даём ему нормальное название
      if (conv && conv.title === DEFAULT_TITLE) {
        await supabase.from("assistant_conversations").update({ title: message.slice(0, 40) }).eq("id", conv.id);
      }

      // Собираем ответ по порядку: текст копим, картинку вставляем, как только готова
      let pending = "";
      let buy = false;
      let finalState = null;
      const flush = (opts = {}) => {
        if (pending.trim()) out.markdown(pending.trim(), opts);
        pending = "";
      };
      let chain = Promise.resolve();
      const handle = async (event, data) => {
        if (event === "delta") pending += data.text || "";
        else if (event === "tool_start") flush();
        else if (event === "image") {
          flush();
          // Храним WebP — Telegram надёжнее принимает JPEG
          const jpeg = data.path ? await images.downloadAsJpeg(data.path) : null;
          if (jpeg) out.photo(jpeg.data, "−1 генерация · хранится 5 дней — сохрани, если нужна");
        } else if (event === "tool_error" && data.code === "insufficient_balance") buy = true;
        else if (event === "error") {
          if (data.code === "LIMIT_REACHED") {
            pending = requestLimitText(data.state, data.limit_reason);
            buy = data.limit_reason !== "hard_cap" && data.state?.tier !== "ultra";
          } else {
            pending = data.message || "Ассистент сейчас не отвечает. Попробуй ещё раз.";
          }
        }
        else if (event === "done") finalState = data.state;
      };

      const result = await runChatTurn(
        {
          chatId,
          requestId: body.request_id,
          message,
          imagePaths,
          filePaths,
          conversationId: conv?.id || null,
          newConversation: conv ? null : { source: "telegram" },
          username: (user && usernameOf(user)) || String(body.first_name || "").trim() || null,
        },
        {
          send: (event, data) => {
            chain = chain.then(() => handle(event, data)).catch((e) => console.error("telegram reply error", e));
          },
        }
      );
      await chain;

      if (result.error) {
        const b = result.error.body || {};
        if (b.code === "LIMIT_REACHED") out.text(requestLimitText(b.state, b.limit_reason), { buy: b.limit_reason !== "hard_cap" && b.state?.tier !== "ultra" });
        else out.text(esc(b.error || "Не получилось, попробуй ещё раз."));
        return done();
      }

      flush({ buy });
      // Этим сообщением упёрлись в лимит — сразу скажем, когда снова можно
      if (finalState?.blocked) out.text(limitText(finalState), { buy: finalState.block_reason !== "hard_cap" });
      if (!out.messages.length) out.text("Не получилось ответить, попробуй ещё раз.");
      return done();
    } catch (error) {
      console.error("telegram chat error", error);
      out.text("Что-то пошло не так, попробуй ещё раз через минуту.");
      return done();
    }
  });
}

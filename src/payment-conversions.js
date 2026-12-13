export const PLATEGA_PAYMENTS_TABLE = "platega_payments";

const METRIKA_GOAL = "billing_pay_success";
const METRIKA_UPLOADS = "https://api-metrika.yandex.net/management/v1/counter/106429810/offline_conversions";
const API_TIMEOUT_MS = 8_000;
const POLL_INTERVAL_MS = 30_000;
const ATTRIBUTION_WINDOW_MS = 21 * 24 * 60 * 60 * 1000;

export function normalizePaymentId(value) {
  const uuid = typeof value === "string" ? value.trim().toLowerCase() : "";
  return /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/.test(uuid) ? uuid : null;
}

export function paymentReturnUrl(value, reference, allowedOrigins, returnPath) {
  try {
    const url = new URL(value);
    const credentials = /^(session(?:_?id|_?token)?|(?:access_?|refresh_?|id_?|auth_?)?token|authorization)$/i;
    for (const key of [...url.searchParams.keys()]) {
      if (credentials.test(key)) url.searchParams.delete(key);
    }
    const hash = new URLSearchParams(url.hash.slice(1).replace(/^\?/, ""));
    if ([...hash.keys()].some(key => credentials.test(key))) url.hash = "";
    url.username = "";
    url.password = "";
    if (allowedOrigins.includes(url.origin)) {
      if (url.pathname === "/" && ["/assistant/", "/ozhivit-foto/", "/ubrat-fon/"].includes(returnPath)) {
        url.pathname = returnPath;
      }
      url.searchParams.set("payment_ref", reference);
    }
    return url.href;
  } catch {
    return value;
  }
}

export function paymentAttribution(value) {
  const { clientId, yclid } = value ?? {};
  return {
    metrika_client_id: typeof clientId === "string" && /^\d{1,32}$/.test(clientId) ? clientId : null,
    yclid: typeof yclid === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(yclid) ? yclid : null,
  };
}

export function confirmedPaymentDetails(body, receivedAt) {
  const details = body.data ?? body.object ?? body.transaction ?? body;
  const rawAmount = body.amount ?? details.amount ?? details.paymentDetails?.amount;
  const rawCurrency = body.currency ?? details.currency ?? details.paymentDetails?.currency;
  const amount = /^(?:\d+)(?:\.\d+)?$/.test(String(rawAmount)) ? Number(rawAmount) : null;
  const currency = typeof rawCurrency === "string" ? rawCurrency.trim().toUpperCase() : "";
  const rawDate = body.confirmedAt ?? body.paidAt ?? body.confirmed_at ?? body.paid_at ??
    details.confirmedAt ?? details.paidAt ?? details.confirmed_at ?? details.paid_at;
  const paidAt = typeof rawDate === "string" && /(?:Z|[+-]\d{2}:\d{2})$/i.test(rawDate)
    ? Date.parse(rawDate)
    : NaN;

  return {
    amount: Number.isFinite(amount) && amount > 0 ? amount : null,
    currency: /^[A-Z]{3}$/.test(currency) ? currency : null,
    paidAt: Number.isFinite(paidAt) && paidAt <= receivedAt.getTime()
      ? new Date(paidAt).toISOString()
      : receivedAt.toISOString(),
  };
}

function uploadComment(transactionId) {
  return `Platega${transactionId.replaceAll("-", "")}`;
}

function uploadForm(job) {
  const seconds = Math.floor(Date.parse(job.paid_at) / 1000);
  const csv = [
    "ClientId,Yclid,Target,DateTime,Price,Currency",
    [job.metrika_client_id ?? "", job.yclid ?? "", METRIKA_GOAL, seconds, job.paid_amount, job.paid_currency].join(","),
  ].join("\r\n") + "\r\n";
  const form = new FormData();
  form.append("file", new Blob([csv], { type: "text/csv;charset=utf-8" }), "conversion.csv");
  return form;
}

function acceptedUpload(uploading) {
  const uploadId = String(uploading?.id ?? "");
  if (!/^\d+$/.test(uploadId)) return null;
  if (uploading.status === "LINKAGE_FAILURE" ||
      (uploading.status === "PROCESSED" && uploading.line_quantity === 0)) {
    return { conversion_state: "failed", conversion_error: "upload_not_matched", metrika_upload_id: uploadId };
  }
  return { conversion_state: "sent", conversion_error: null, metrika_upload_id: uploadId };
}

function postpone(job, state, reason, retryAfter = null) {
  const seconds = Number(retryAfter);
  const retryMs = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(retryAfter) - Date.now();
  const minimum = Number.isFinite(retryMs) ? Math.min(retryMs, 24 * 60 * 60 * 1000) : 0;
  const backoff = Math.min(60_000 * (2 ** Math.min(job.conversion_attempts, 8)), 6 * 60 * 60 * 1000);
  return {
    conversion_state: state,
    conversion_error: reason,
    conversion_next_at: new Date(Date.now() + Math.max(backoff, minimum)).toISOString(),
  };
}

async function submitConversion(job, request) {
  if (Date.now() - Date.parse(job.paid_at) > ATTRIBUTION_WINDOW_MS) {
    return { conversion_state: "failed", conversion_error: "attribution_expired" };
  }

  const query = new URLSearchParams({ comment: uploadComment(job.transaction_id) });
  let response;
  try {
    response = await request(`/upload?${query}`, { method: "POST", body: uploadForm(job) });
  } catch {
    return postpone(job, "uncertain", "submission_unconfirmed");
  }
  if (response.ok) {
    const data = await response.json().catch(() => null);
    return acceptedUpload(data?.uploading) ?? postpone(job, "uncertain", "missing_upload_id");
  }

  const reason = `http_${response.status}`;
  if ([401, 403, 429].includes(response.status)) {
    return postpone(job, "pending", reason, response.headers.get("retry-after"));
  }
  if (response.status === 408 || response.status >= 500) {
    return postpone(job, "uncertain", reason);
  }
  return { conversion_state: "failed", conversion_error: reason };
}

async function reconcileConversion(job, request) {
  // У API загрузки нет ключа идемпотентности. При потере ответа ищем уже принятую загрузку.
  try {
    const response = await request("/uploadings?type=BASIC&limit=10000");
    if (response.ok) {
      const { uploadings } = await response.json();
      const existing = uploadings?.find((upload) => upload.comment === uploadComment(job.transaction_id));
      const result = acceptedUpload(existing);
      if (result) return result;
    }
  } catch {
    // Следующая попытка сверяет список, не отправляя покупку повторно.
  }
  if (Date.now() - Date.parse(job.paid_at) > ATTRIBUTION_WINDOW_MS) {
    return { conversion_state: "failed", conversion_error: "upload_requires_review" };
  }
  return postpone(job, "uncertain", "upload_requires_review");
}

export async function processPaymentConversions({ supabase, token, fetchImpl = fetch }) {
  const request = (path, options) => fetchImpl(`${METRIKA_UPLOADS}${path}`, {
    ...options,
    headers: { Authorization: `OAuth ${token}` },
    signal: AbortSignal.timeout(API_TIMEOUT_MS),
    redirect: "error",
  });

  for (let i = 0; i < 10; i += 1) {
    const { data: jobs, error: claimError } = await supabase.rpc("claim_platega_conversion");
    if (claimError) throw claimError;
    const job = jobs?.[0];
    if (!job) return;

    const result = job.reconcile
      ? await reconcileConversion(job, request)
      : await submitConversion(job, request);
    const { error: saveError } = await supabase
      .from(PLATEGA_PAYMENTS_TABLE)
      .update({ ...result, conversion_lease: null })
      .eq("transaction_id", job.transaction_id)
      .eq("conversion_lease", job.conversion_lease);
    if (saveError) throw saveError;
    if (["http_401", "http_403", "http_429"].includes(result.conversion_error)) return;
  }
}

export function startPaymentConversions({ supabase, token }) {
  if (!supabase || !token) return;
  const poll = async () => {
    try {
      await processPaymentConversions({ supabase, token });
    } catch (error) {
      // Не логируем тело ответа, данные покупателя или токен.
      console.error("Metrika offline conversion queue failed", error?.code ?? "queue_error");
    } finally {
      setTimeout(poll, POLL_INTERVAL_MS).unref();
    }
  };
  void poll();
}

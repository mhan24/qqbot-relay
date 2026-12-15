import { Buffer } from "node:buffer";
import {
  bytesToHex,
  ed25519SignWithKey,
  ed25519VerifyWithKey,
  getWebhookKeyPair,
  hexToBytes,
} from "./ed25519";
import {
  deleteMessage,
  extractEventTarget,
  htmlToMarkdown,
  isRateLimitError,
  isRecord,
  MAX_MESSAGE,
  MAX_MESSAGE_BYTES,
  parseMode,
  parseTarget,
  sendMessage,
  sendMessageChunks,
  sendPhoto,
  splitMessage,
  UpstreamError,
  type ChatType,
} from "./qq";

const VERSION = "4.2";
const MAX_BODY = 65536;
const MAX_MULTIPART_PHOTO_BODY = 6 * 1024 * 1024;
const MAX_PHOTO_FILE_BYTES = 5 * 1024 * 1024;
const MAX_ID_LENGTH = 256;
const WEBHOOK_MAX_BODY = 65536;
const WEBHOOK_PATH = "/qqbot/webhook";
const WEBHOOK_TIMESTAMP_WINDOW_SEC = 300;
const WEBHOOK_DEDUPE_TTL_MS = 120_000;
const WEBHOOK_DEDUPE_MAX = 500;
const TIMESTAMP_RE = /^[0-9]{1,20}$/;
const EVENT_TYPE_RE = /^[A-Z0-9_]{1,64}$/;
const KNOWN_BOT_METHODS = new Set(["getMe", "sendMessage", "sendPhoto", "deleteMessage"]);
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

const seenWebhookEvents = new Map<string, number>();

export function resetWebhookDedupe(): void {
  seenWebhookEvents.clear();
}

function isDuplicateWebhookEvent(eventId: string): boolean {
  const now = Date.now();
  const expiresAt = seenWebhookEvents.get(eventId);
  if (expiresAt !== undefined && expiresAt > now) {
    return true;
  }
  if (seenWebhookEvents.size >= WEBHOOK_DEDUPE_MAX) {
    for (const [key, exp] of seenWebhookEvents) {
      if (exp <= now || seenWebhookEvents.size >= WEBHOOK_DEDUPE_MAX) {
        seenWebhookEvents.delete(key);
      }
      if (seenWebhookEvents.size < WEBHOOK_DEDUPE_MAX) {
        break;
      }
    }
  }
  seenWebhookEvents.set(eventId, now + WEBHOOK_DEDUPE_TTL_MS);
  return false;
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    let pathname = "/";
    let response: Response;
    try {
      const url = new URL(request.url);
      pathname = url.pathname;
      response = await routeRequest(request, url, env, ctx);
    } catch (err) {
      console.error(
        JSON.stringify({
          event: "unhandled_error",
          type: err instanceof Error ? err.name : typeof err,
          route: safeRoute(pathname),
        }),
      );
      response = errorJson(500, "Internal Server Error");
    }

    console.log(
      JSON.stringify({
        event: "request",
        method: request.method,
        route: safeRoute(pathname),
        status: response.status,
      }),
    );
    return response;
  },
} satisfies ExportedHandler<Env>;

async function routeRequest(
  request: Request,
  url: URL,
  env: Env,
  ctx: ExecutionContext,
): Promise<Response> {
  if (request.url.length > 4096) {
    return errorJson(414, "URI Too Long");
  }

  const pathname = url.pathname;

  if (pathname === "/" || pathname === "/healthz") {
    if (request.method !== "GET") {
      return errorJson(405, "Method Not Allowed");
    }
    return jsonResponse(200, { ok: true, service: "qqbot", version: VERSION });
  }

  if (pathname === WEBHOOK_PATH) {
    if (request.method !== "POST") {
      return errorJson(405, "Method Not Allowed");
    }
    return handleWebhook(request, env, ctx);
  }

  const parsed = parseBotRoute(pathname);
  if (parsed === null) {
    return errorJson(404, "Not Found");
  }

  if (request.method !== "GET" && request.method !== "POST") {
    return errorJson(405, "Method Not Allowed");
  }

  if (!env.QQBOT_TOKEN || !(await timingSafeEqualString(parsed.token, env.QQBOT_TOKEN))) {
    return errorJson(401, "Unauthorized");
  }

  if (!parsed.method || !KNOWN_BOT_METHODS.has(parsed.method)) {
    return errorJson(404, "Not Found");
  }

  if (parsed.method === "getMe") {
    return handleGetMe(env);
  }

  const params = await parseMethodParams(request, url, parsed.method === "sendPhoto");
  if (params instanceof Response) {
    return params;
  }

  if (parsed.method === "sendMessage") {
    return handleSendMessage(params, env);
  }
  if (parsed.method === "sendPhoto") {
    return handleSendPhoto(params, env);
  }
  return handleDeleteMessage(params, env);
}

function handleGetMe(env: Env): Response {
  const numericId = Number.parseInt(env.QQBOT_APP_ID, 10);
  return jsonResponse(200, {
    ok: true,
    result: {
      id: Number.isSafeInteger(numericId) ? numericId : 0,
      is_bot: true,
      first_name: "QQBot",
      username: env.QQBOT_APP_ID ? `qqbot_${env.QQBOT_APP_ID}` : "qqbot",
    },
  });
}

async function handleWebhook(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  if (!env.QQBOT_APP_SECRET) {
    return errorJson(503, "Service Unavailable: webhook not configured");
  }

  const appIdHeader = request.headers.get("X-Bot-Appid");
  if (appIdHeader !== null && appIdHeader !== env.QQBOT_APP_ID) {
    return errorJson(401, "Unauthorized");
  }

  const rawResult = await readBoundedBody(request, WEBHOOK_MAX_BODY);
  if (rawResult instanceof Response) {
    return rawResult;
  }

  const timestamp = request.headers.get("X-Signature-Timestamp") ?? "";
  const sigBytes = hexToBytes(request.headers.get("X-Signature-Ed25519") ?? "");

  if (!TIMESTAMP_RE.test(timestamp) || !sigBytes || sigBytes.byteLength !== 64) {
    console.log(JSON.stringify({ event: "webhook_bad_signature" }));
    return errorJson(401, "Unauthorized");
  }

  const tsSec = Number(timestamp);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsSec) || Math.abs(nowSec - tsSec) > WEBHOOK_TIMESTAMP_WINDOW_SEC) {
    console.log(JSON.stringify({ event: "webhook_stale_timestamp" }));
    return errorJson(401, "Unauthorized");
  }

  const keys = getWebhookKeyPair(env.QQBOT_APP_SECRET);
  const tsBytes = encoder.encode(timestamp);
  const signedPayload = new Uint8Array(tsBytes.byteLength + rawResult.byteLength);
  signedPayload.set(tsBytes, 0);
  signedPayload.set(rawResult, tsBytes.byteLength);

  if (!ed25519VerifyWithKey(keys.publicKey, signedPayload, sigBytes)) {
    console.log(JSON.stringify({ event: "webhook_bad_signature" }));
    return errorJson(401, "Unauthorized");
  }

  const data = parseJsonObject(rawResult);
  if (data instanceof Response) {
    return data;
  }

  const op = data.op;
  const d = data.d;

  if (op === 13) {
    const plain = isRecord(d) && typeof d.plain_token === "string" ? d.plain_token : null;
    const eventTs = isRecord(d) && typeof d.event_ts === "string" ? d.event_ts : null;
    if (plain === null || eventTs === null) {
      return errorJson(400, "Bad Request: invalid validation payload");
    }
    const sig = bytesToHex(ed25519SignWithKey(keys.privateKey, encoder.encode(eventTs + plain)));
    console.log(JSON.stringify({ event: "webhook_validation" }));
    return jsonResponse(200, { plain_token: plain, signature: sig });
  }

  if (op === 0) {
    const rawType = data.t;
    const eventType = typeof rawType === "string" && EVENT_TYPE_RE.test(rawType) ? rawType : null;
    const topEventId = typeof data.id === "string" && data.id.length > 0 ? data.id : null;

    if (topEventId && isDuplicateWebhookEvent(topEventId)) {
      console.log(JSON.stringify({ event: "webhook_duplicate", type: eventType }));
      return jsonResponse(200, { op: 12, d: {} });
    }

    const { chatId, replyTarget, msgId, eventId } = extractEventTarget(eventType, d, topEventId);
    const logEntry: Record<string, unknown> = { event: "webhook_event", type: eventType };
    if (chatId) {
      logEntry.chat_id = chatId;
    }
    console.log(JSON.stringify(logEntry));

    if (env.QQBOT_WEBHOOK_REPLY !== "0" && replyTarget && chatId && (msgId || eventId)) {
      ctx.waitUntil(
        replyChatId(env, replyTarget.chatType, replyTarget.openid, chatId, msgId ?? undefined, eventId ?? undefined),
      );
    }
  }

  return jsonResponse(200, { op: 12, d: {} });
}

async function replyChatId(
  env: Env,
  chatType: ChatType,
  openid: string,
  chatId: string,
  msgId?: string,
  eventId?: string,
): Promise<void> {
  const label = chatType === "group" ? "本群 chat_id：" : "你的 chat_id：";
  try {
    await sendMessage({
      appId: env.QQBOT_APP_ID,
      appSecret: env.QQBOT_APP_SECRET,
      chatType,
      openid,
      text: label + chatId,
      msgId,
      eventId,
    });
  } catch (err) {
    logUpstreamError("webhook_reply_error", err);
  }
}

async function handleSendMessage(data: Record<string, unknown>, env: Env): Promise<Response> {
  let target;
  try {
    target = parseTarget(data.chat_id);
  } catch {
    return errorJson(400, "Bad Request: invalid chat_id");
  }

  let mode;
  try {
    mode = parseMode(data.parse_mode);
  } catch {
    return errorJson(400, "Bad Request: unsupported parse_mode");
  }

  const rawText = data.text;
  if (typeof rawText !== "string" || rawText.trim().length === 0) {
    return errorJson(400, "Bad Request: message text is empty");
  }
  if (hasLoneSurrogate(rawText)) {
    return errorJson(400, "Bad Request: invalid message encoding");
  }

  const markdown = mode === "markdown" || mode === "html";
  const text = mode === "html" ? htmlToMarkdown(rawText) : rawText;
  if (text.trim().length === 0) {
    return errorJson(400, "Bad Request: message text is empty");
  }

  const chunks = splitMessage(text);
  if (chunks === null) {
    return errorJson(413, "Payload Too Large: message too large");
  }

  const msgId = pickOptionalId(data.msg_id, data.reply_to_message_id);
  if (msgId instanceof Response) {
    return msgId;
  }
  const eventId = parseOptionalId(data.event_id);
  if (eventId instanceof Response) {
    return eventId;
  }

  const keyboard = parseOptionalKeyboard(data.keyboard);
  if (keyboard instanceof Response) {
    return keyboard;
  }

  try {
    const results = await sendMessageChunks(
      {
        appId: env.QQBOT_APP_ID,
        appSecret: env.QQBOT_APP_SECRET,
        chatType: target.chatType,
        openid: target.openid,
        markdown,
        msgId,
        eventId,
        keyboard,
      },
      chunks,
    );

    const last = results[results.length - 1];
    const result: Record<string, unknown> = {
      message_id: last.id,
      id: last.id,
      chat: { id: target.openid, type: target.chatType },
    };
    if (last.timestamp) {
      result.timestamp = last.timestamp;
    }
    if (results.length > 1) {
      result.message_ids = results.map((r) => r.id);
    }
    return jsonResponse(200, { ok: true, result });
  } catch (err) {
    return handleUpstreamError(err);
  }
}

async function handleSendPhoto(data: Record<string, unknown>, env: Env): Promise<Response> {
  let target;
  try {
    target = parseTarget(data.chat_id);
  } catch {
    return errorJson(400, "Bad Request: invalid chat_id");
  }

  const photo = data.photo;
  let photoUrl: string | undefined;
  let photoBase64: string | undefined;

  if (typeof photo === "string") {
    if (photo.length === 0 || photo.length > 2048 || !isHttpUrl(photo)) {
      return errorJson(400, "Bad Request: invalid photo url");
    }
    photoUrl = photo;
  } else if (photo instanceof Blob) {
    if (photo.size < 1) {
      return errorJson(400, "Bad Request: empty photo file");
    }
    if (photo.size > MAX_PHOTO_FILE_BYTES) {
      return errorJson(413, "Payload Too Large: photo file too large");
    }
    photoBase64 = Buffer.from(await photo.arrayBuffer()).toString("base64");
  } else {
    return errorJson(400, "Bad Request: invalid photo");
  }

  let caption: string | undefined;
  if (data.caption !== undefined && data.caption !== null) {
    if (typeof data.caption !== "string") {
      return errorJson(400, "Bad Request: invalid caption");
    }
    if (hasLoneSurrogate(data.caption)) {
      return errorJson(400, "Bad Request: invalid caption encoding");
    }
    if (data.caption.length > MAX_MESSAGE || encoder.encode(data.caption).byteLength > MAX_MESSAGE_BYTES) {
      return errorJson(413, "Payload Too Large: caption too large");
    }
    if (data.caption.trim().length > 0) {
      caption = data.caption;
    }
  }

  const msgId = pickOptionalId(data.msg_id, data.reply_to_message_id);
  if (msgId instanceof Response) {
    return msgId;
  }
  const eventId = parseOptionalId(data.event_id);
  if (eventId instanceof Response) {
    return eventId;
  }

  try {
    const upstream = await sendPhoto({
      appId: env.QQBOT_APP_ID,
      appSecret: env.QQBOT_APP_SECRET,
      chatType: target.chatType,
      openid: target.openid,
      photoUrl,
      photoBase64,
      caption,
      msgId,
      eventId,
    });

    const result: Record<string, unknown> = {
      message_id: upstream.id,
      id: upstream.id,
      chat: { id: target.openid, type: target.chatType },
    };
    if (upstream.timestamp) {
      result.timestamp = upstream.timestamp;
    }
    return jsonResponse(200, { ok: true, result });
  } catch (err) {
    return handleUpstreamError(err);
  }
}

async function handleDeleteMessage(data: Record<string, unknown>, env: Env): Promise<Response> {
  let target;
  try {
    target = parseTarget(data.chat_id);
  } catch {
    return errorJson(400, "Bad Request: invalid chat_id");
  }

  const rawMsgId = data.message_id;
  if (
    typeof rawMsgId !== "string" ||
    rawMsgId.trim().length === 0 ||
    rawMsgId.length > MAX_ID_LENGTH ||
    rawMsgId.includes("/") ||
    rawMsgId.includes("..") ||
    /[\r\n]/.test(rawMsgId)
  ) {
    return errorJson(400, "Bad Request: invalid message_id");
  }

  try {
    await deleteMessage({
      appId: env.QQBOT_APP_ID,
      appSecret: env.QQBOT_APP_SECRET,
      chatType: target.chatType,
      openid: target.openid,
      messageId: rawMsgId.trim(),
    });
    return jsonResponse(200, { ok: true, result: true });
  } catch (err) {
    return handleUpstreamError(err);
  }
}

function handleUpstreamError(err: unknown): Response {
  logUpstreamError("upstream_error", err);
  const codeSuffix = err instanceof UpstreamError && err.errCode !== undefined ? ` (err_code=${err.errCode})` : "";
  if (isRateLimitError(err)) {
    return errorJson(429, `Too Many Requests: QQ upstream rate limit${codeSuffix}`);
  }
  return errorJson(502, `Bad Gateway: QQ upstream request failed${codeSuffix}`);
}

function logUpstreamError(event: string, err: unknown): void {
  const entry: Record<string, unknown> = {
    event,
    type: err instanceof Error ? err.name : typeof err,
  };
  if (err instanceof UpstreamError) {
    if (err.status !== undefined) entry.upstream_status = err.status;
    if (err.errCode !== undefined) entry.err_code = err.errCode;
    if (err.traceId !== undefined) entry.trace_id = err.traceId;
  }
  console.error(JSON.stringify(entry));
}

async function parseMethodParams(
  request: Request,
  url: URL,
  allowFileUpload: boolean,
): Promise<Record<string, unknown> | Response> {
  if (request.method === "GET") {
    return searchParamsToRecord(url.searchParams);
  }

  const rawContentType = request.headers.get("Content-Type");
  const contentType = (rawContentType ?? "").split(";", 1)[0].trim().toLowerCase();

  if (contentType === "application/json") {
    const raw = await readBoundedBody(request, MAX_BODY);
    if (raw instanceof Response) {
      return raw;
    }
    return parseJsonObject(raw);
  }

  if (contentType === "application/x-www-form-urlencoded") {
    const raw = await readBoundedBody(request, MAX_BODY);
    if (raw instanceof Response) {
      return raw;
    }
    try {
      return searchParamsToRecord(new URLSearchParams(decoder.decode(raw)));
    } catch {
      return errorJson(400, "Bad Request: invalid form encoding");
    }
  }

  if (contentType === "multipart/form-data") {
    const limit = allowFileUpload ? MAX_MULTIPART_PHOTO_BODY : MAX_BODY;
    const contentLengthHeader = request.headers.get("Content-Length");
    if (contentLengthHeader !== null) {
      const declared = Number(contentLengthHeader);
      if (!Number.isInteger(declared) || declared < 1) {
        return errorJson(400, "Bad Request: invalid content length");
      }
      if (declared > limit) {
        return errorJson(413, "Payload Too Large: body too large");
      }
    }
    let form: FormData;
    try {
      form = await request.formData();
    } catch {
      return errorJson(400, "Bad Request: invalid multipart form data");
    }
    const out: Record<string, unknown> = {};
    for (const [key, value] of form.entries()) {
      out[key] = value;
    }
    return out;
  }

  if (contentType === "" && Array.from(url.searchParams.keys()).length > 0) {
    return searchParamsToRecord(url.searchParams);
  }

  return errorJson(415, "Unsupported Media Type: application/json, application/x-www-form-urlencoded, or multipart/form-data required");
}

function searchParamsToRecord(params: URLSearchParams): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of params.entries()) {
    out[key] = value;
  }
  return out;
}

function pickOptionalId(primary: unknown, fallback: unknown): string | undefined | Response {
  const chosen = primary === undefined || primary === null || primary === "" ? fallback : primary;
  return parseOptionalId(chosen);
}

function parseOptionalId(value: unknown): string | undefined | Response {
  if (value === undefined || value === null || value === "") {
    return undefined;
  }
  if (typeof value !== "string" || value.length > MAX_ID_LENGTH) {
    return errorJson(400, "Bad Request: invalid id field");
  }
  return value;
}

function parseOptionalKeyboard(value: unknown): Record<string, unknown> | undefined | Response {
  if (value === undefined || value === null || value === "") {
    return undefined;
  }
  if (typeof value === "string") {
    try {
      const parsed: unknown = JSON.parse(value);
      if (!isRecord(parsed)) {
        return errorJson(400, "Bad Request: invalid keyboard");
      }
      return parsed;
    } catch {
      return errorJson(400, "Bad Request: invalid keyboard");
    }
  }
  if (!isRecord(value)) {
    return errorJson(400, "Bad Request: invalid keyboard");
  }
  return value;
}

function isHttpUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function parseBotRoute(pathname: string): { token: string; method: string | null } | null {
  if (!pathname.startsWith("/bot")) {
    return null;
  }
  const rest = pathname.slice(4);
  const slashIdx = rest.indexOf("/");
  if (slashIdx === -1) {
    const token = safeDecodeURIComponent(rest);
    return token === null ? null : { token, method: null };
  }
  const tokenPart = rest.slice(0, slashIdx);
  const method = rest.slice(slashIdx + 1);
  const token = safeDecodeURIComponent(tokenPart);
  if (token === null) {
    return null;
  }
  if (method.length === 0 || method.includes("/")) {
    return { token, method: null };
  }
  return { token, method };
}

function safeDecodeURIComponent(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

function safeRoute(pathname: string): string {
  if (pathname === "/" || pathname === "/healthz" || pathname === WEBHOOK_PATH) {
    return pathname;
  }
  if (pathname.startsWith("/bot")) {
    const parsed = parseBotRoute(pathname);
    return parsed?.method && KNOWN_BOT_METHODS.has(parsed.method) ? `/bot***/${parsed.method}` : "/bot***";
  }
  return "other";
}

async function timingSafeEqualString(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  return crypto.subtle.timingSafeEqual(hashA, hashB);
}

async function readBoundedBody(request: Request, limit: number): Promise<Uint8Array | Response> {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader !== null) {
    const declared = Number(contentLengthHeader);
    if (!Number.isInteger(declared) || declared < 1) {
      return errorJson(400, "Bad Request: invalid content length");
    }
    if (declared > limit) {
      return errorJson(413, "Payload Too Large: body too large");
    }
  }

  if (!request.body) {
    return errorJson(400, "Bad Request: empty body");
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) {
        await reader.cancel();
        return errorJson(413, "Payload Too Large: body too large");
      }
      chunks.push(value);
    }
  } catch {
    return errorJson(400, "Bad Request: failed to read body");
  }

  if (total === 0) {
    return errorJson(400, "Bad Request: empty body");
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function parseJsonObject(raw: Uint8Array): Record<string, unknown> | Response {
  try {
    const parsed: unknown = JSON.parse(decoder.decode(raw));
    if (!isRecord(parsed)) {
      return errorJson(400, "Bad Request: invalid JSON");
    }
    return parsed;
  } catch {
    return errorJson(400, "Bad Request: invalid JSON");
  }
}

function hasLoneSurrogate(str: string): boolean {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        return true;
      }
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function errorJson(code: number, description: string): Response {
  return jsonResponse(code, { ok: false, error_code: code, description });
}

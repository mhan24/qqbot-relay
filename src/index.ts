import { bytesToHex, ed25519Sign, ed25519Verify, hexToBytes, webhookSeed } from "./ed25519";
import {
  extractEventTarget,
  isRecord,
  MAX_MESSAGE,
  MAX_MESSAGE_BYTES,
  parseModeFlag,
  parseTarget,
  sendMessage,
  UpstreamError,
  type ChatType,
} from "./qq";

const VERSION = "4.0";
const MAX_BODY = 8192;
const WEBHOOK_MAX_BODY = 65536;
const WEBHOOK_PATH = "/qqbot/webhook";
const TIMESTAMP_RE = /^[0-9]{1,20}$/;
const EVENT_TYPE_RE = /^[A-Z0-9_]{1,64}$/;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const response = await routeRequest(request, pathname, env, ctx);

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
  pathname: string,
  env: Env,
  ctx: ExecutionContext,
): Promise<Response> {
  if (request.url.length > 2048) {
    return errorJson(414, "URI Too Long");
  }

  if (request.method === "GET") {
    if (pathname === "/" || pathname === "/healthz") {
      return jsonResponse(200, { ok: true, service: "qqbot", version: VERSION });
    }
    if (pathname.startsWith("/bot")) {
      return errorJson(405, "Method Not Allowed");
    }
    return errorJson(404, "Not Found");
  }

  if (request.method !== "POST") {
    if (pathname === "/" || pathname === "/healthz" || pathname === WEBHOOK_PATH || pathname.startsWith("/bot")) {
      return errorJson(405, "Method Not Allowed");
    }
    return errorJson(404, "Not Found");
  }

  if (pathname === WEBHOOK_PATH) {
    return handleWebhook(request, env, ctx);
  }

  const parsed = parseBotRoute(pathname);
  if (parsed === null) {
    return errorJson(404, "Not Found");
  }

  if (!env.QQBOT_TOKEN || !(await timingSafeEqualString(parsed.token, env.QQBOT_TOKEN))) {
    return errorJson(401, "Unauthorized");
  }

  if (parsed.method !== "sendMessage") {
    return errorJson(404, "Not Found");
  }

  const contentType = (request.headers.get("Content-Type") ?? "").split(";", 1)[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    return errorJson(415, "Unsupported Media Type: application/json required");
  }

  const bodyResult = await readBoundedBody(request, MAX_BODY);
  if (bodyResult instanceof Response) {
    return bodyResult;
  }

  const data = parseJsonObject(bodyResult);
  if (data instanceof Response) {
    return data;
  }

  return handleSend(data, env);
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
  const seed = webhookSeed(env.QQBOT_APP_SECRET);

  if (!TIMESTAMP_RE.test(timestamp) || !sigBytes || sigBytes.byteLength !== 64) {
    console.log(JSON.stringify({ event: "webhook_bad_signature" }));
    return errorJson(401, "Unauthorized");
  }

  const tsBytes = encoder.encode(timestamp);
  const signedPayload = new Uint8Array(tsBytes.byteLength + rawResult.byteLength);
  signedPayload.set(tsBytes, 0);
  signedPayload.set(rawResult, tsBytes.byteLength);

  if (!ed25519Verify(seed, signedPayload, sigBytes)) {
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
    const sig = bytesToHex(ed25519Sign(seed, encoder.encode(eventTs + plain)));
    console.log(JSON.stringify({ event: "webhook_validation" }));
    return jsonResponse(200, { plain_token: plain, signature: sig });
  }

  if (op === 0) {
    const rawType = data.t;
    const eventType = typeof rawType === "string" && EVENT_TYPE_RE.test(rawType) ? rawType : null;
    const { chatId, replyTarget, msgId } = extractEventTarget(eventType, d);
    const logEntry: Record<string, unknown> = { event: "webhook_event", type: eventType };
    if (chatId) {
      logEntry.chat_id = chatId;
    }
    console.log(JSON.stringify(logEntry));

    if (env.QQBOT_WEBHOOK_REPLY !== "0" && replyTarget && chatId && msgId) {
      ctx.waitUntil(replyChatId(env, replyTarget.chatType, replyTarget.openid, chatId, msgId));
    }
  }

  return jsonResponse(200, { op: 12 });
}

async function replyChatId(
  env: Env,
  chatType: ChatType,
  openid: string,
  chatId: string,
  msgId: string,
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
    });
  } catch (err) {
    logUpstreamError("webhook_reply_error", err);
  }
}

async function handleSend(data: Record<string, unknown>, env: Env): Promise<Response> {
  let target;
  try {
    target = parseTarget(data.chat_id);
  } catch {
    return errorJson(400, "Bad Request: invalid chat_id");
  }

  let markdown;
  try {
    markdown = parseModeFlag(data.parse_mode);
  } catch {
    return errorJson(400, "Bad Request: unsupported parse_mode");
  }

  const text = data.text;
  if (typeof text !== "string" || text.trim().length === 0) {
    return errorJson(400, "Bad Request: message text is empty");
  }
  if (hasLoneSurrogate(text)) {
    return errorJson(400, "Bad Request: invalid message encoding");
  }
  if (text.length > MAX_MESSAGE || encoder.encode(text).byteLength > MAX_MESSAGE_BYTES) {
    return errorJson(413, "Payload Too Large: message too large");
  }

  let msgId: string | undefined;
  if (data.msg_id !== undefined && data.msg_id !== null) {
    if (typeof data.msg_id !== "string" || data.msg_id.length === 0 || data.msg_id.length > 128) {
      return errorJson(400, "Bad Request: invalid msg_id");
    }
    msgId = data.msg_id;
  }

  try {
    const upstream = await sendMessage({
      appId: env.QQBOT_APP_ID,
      appSecret: env.QQBOT_APP_SECRET,
      chatType: target.chatType,
      openid: target.openid,
      text,
      markdown,
      msgId,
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
    logUpstreamError("upstream_error", err);
    return errorJson(502, "Bad Gateway: QQ upstream request failed");
  }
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
    return parsed?.method === "sendMessage" ? "/bot***/sendMessage" : "/bot***";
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

export const API_BASE = "https://api.bot.qq.com";
export const OPENID_RE = /^[A-Za-z0-9_-]{1,128}$/;
export const MAX_MESSAGE = 2000;
export const MAX_MESSAGE_BYTES = 8000;

export type ChatType = "private" | "group";

export interface Target {
  chatType: ChatType;
  openid: string;
}

export interface SendMessageOptions {
  appId: string;
  appSecret: string;
  chatType: ChatType;
  openid: string;
  text: string;
  markdown?: boolean;
  msgId?: string;
}

export interface QQMessageResult {
  id: string;
  timestamp?: string;
}

export interface ExtractedEventTarget {
  chatId: string | null;
  replyTarget: Target | null;
  msgId: string | null;
}

export class UpstreamError extends Error {
  readonly status?: number;
  readonly errCode?: number;
  readonly traceId?: string;

  constructor(
    reason: string,
    opts?: { status?: unknown; errCode?: unknown; traceId?: unknown },
  ) {
    super(reason);
    this.name = "UpstreamError";
    if (typeof opts?.status === "number" && Number.isInteger(opts.status)) {
      this.status = opts.status;
    }
    if (typeof opts?.errCode === "number" && Number.isInteger(opts.errCode)) {
      this.errCode = opts.errCode;
    }
    if (typeof opts?.traceId === "string" && opts.traceId.length > 0 && opts.traceId.length <= 128) {
      this.traceId = opts.traceId;
    }
  }
}

interface TokenCacheEntry {
  appId: string;
  token: string;
  expiresAt: number;
}

let cachedToken: TokenCacheEntry | null = null;
let pendingTokenFetch: { appId: string; promise: Promise<string> } | null = null;

export function resetTokenCache(): void {
  cachedToken = null;
  pendingTokenFetch = null;
}

function invalidateToken(appId: string, badToken: string): void {
  if (cachedToken && cachedToken.appId === appId && cachedToken.token === badToken) {
    cachedToken = null;
  }
}

function nextMsgSeq(): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return (buf[0] & 0x7fffffff) || 1;
}

export async function getAccessToken(appId: string, appSecret: string): Promise<{ token: string; fromCache: boolean }> {
  const now = Date.now();
  if (cachedToken && cachedToken.appId === appId && cachedToken.expiresAt > now + 60_000) {
    return { token: cachedToken.token, fromCache: true };
  }

  if (pendingTokenFetch && pendingTokenFetch.appId === appId) {
    return { token: await pendingTokenFetch.promise, fromCache: false };
  }

  const promise = (async () => {
    const response = await fetch(`${API_BASE}/app/getAppAccessToken`, {
      method: "POST",
      headers: { "Content-Type": "application/json; charset=utf-8" },
      body: JSON.stringify({ appId, clientSecret: appSecret }),
      signal: AbortSignal.timeout(15_000),
    });

    if (!response.ok) {
      throw new UpstreamError("token_http_error", { status: response.status });
    }

    const data: unknown = await response.json().catch(() => null);
    if (!isRecord(data)) {
      throw new UpstreamError("invalid_token_response", { status: response.status });
    }

    if (data.code !== undefined && data.code !== null && data.code !== 0) {
      throw new UpstreamError("token_error", { status: response.status, errCode: data.code });
    }

    const token = data.access_token;
    if (typeof token !== "string" || token.length === 0) {
      throw new UpstreamError("missing_access_token", { status: response.status });
    }

    const rawExpiry = Number(data.expires_in ?? 7200);
    const expirySeconds = Number.isFinite(rawExpiry) ? Math.max(0, rawExpiry) : 7200;
    cachedToken = {
      appId,
      token,
      expiresAt: Date.now() + expirySeconds * 1000,
    };
    return token;
  })();

  pendingTokenFetch = { appId, promise };
  try {
    return { token: await promise, fromCache: false };
  } finally {
    if (pendingTokenFetch?.promise === promise) {
      pendingTokenFetch = null;
    }
  }
}

export async function sendMessage(opts: SendMessageOptions): Promise<QQMessageResult> {
  const { token, fromCache } = await getAccessToken(opts.appId, opts.appSecret);
  try {
    return await postMessageWithToken(opts, token);
  } catch (err) {
    // Only auto-retry once when a cached token was rejected as expired/invalid.
    if (
      fromCache &&
      err instanceof UpstreamError &&
      (err.status === 401 || err.errCode === 11241 || err.errCode === 11242)
    ) {
      const fresh = await getAccessToken(opts.appId, opts.appSecret);
      return await postMessageWithToken(opts, fresh.token);
    }
    throw err;
  }
}

async function postMessageWithToken(opts: SendMessageOptions, token: string): Promise<QQMessageResult> {
  const route = opts.chatType === "group" ? "groups" : "users";
  const payload: Record<string, unknown> = {
    msg_seq: nextMsgSeq(),
  };
  if (opts.msgId) {
    payload.msg_id = opts.msgId;
  }
  if (opts.markdown) {
    payload.msg_type = 2;
    payload.markdown = { content: opts.text };
  } else {
    payload.msg_type = 0;
    payload.content = opts.text;
  }

  const response = await fetch(`${API_BASE}/v2/${route}/${opts.openid}/messages`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      Authorization: `QQBot ${token}`,
    },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(15_000),
  });

  const headerTraceId = response.headers.get("X-Tps-trace-ID") ?? undefined;
  const result: unknown = await response.json().catch(() => null);

  if (!response.ok) {
    if (response.status === 401) {
      invalidateToken(opts.appId, token);
    }
    const errCode = isRecord(result) ? (result.err_code ?? result.code) : undefined;
    const traceId = (isRecord(result) && typeof result.trace_id === "string" ? result.trace_id : undefined) ?? headerTraceId;
    if (errCode === 11241 || errCode === 11242) {
      invalidateToken(opts.appId, token);
    }
    throw new UpstreamError("http_error", { status: response.status, errCode, traceId });
  }

  if (!isRecord(result)) {
    throw new UpstreamError("invalid_json", { status: response.status, traceId: headerTraceId });
  }

  const errCode = result.err_code ?? result.code;
  const traceId = (typeof result.trace_id === "string" ? result.trace_id : undefined) ?? headerTraceId;
  if (errCode === 11241 || errCode === 11242) {
    invalidateToken(opts.appId, token);
  }

  const hasErr = errCode !== undefined && errCode !== null && errCode !== 0;
  if (response.status !== 200 || hasErr || typeof result.id !== "string" || result.id.length === 0) {
    throw new UpstreamError("api_error", { status: response.status, errCode, traceId });
  }

  return {
    id: result.id,
    timestamp: typeof result.timestamp === "string" ? result.timestamp : undefined,
  };
}

export function parseTarget(chatId: unknown): Target {
  if (typeof chatId !== "string" && (typeof chatId !== "number" || !Number.isInteger(chatId))) {
    throw new Error("invalid chat_id");
  }
  const raw = String(chatId).trim();
  const colonIdx = raw.indexOf(":");
  let chatType: ChatType;
  let openid: string;

  if (colonIdx !== -1) {
    const kind = raw.slice(0, colonIdx).toLowerCase();
    openid = raw.slice(colonIdx + 1);
    if (kind !== "user" && kind !== "c2c" && kind !== "group") {
      throw new Error("invalid chat_id prefix");
    }
    chatType = kind === "group" ? "group" : "private";
  } else {
    chatType = "private";
    openid = raw;
  }

  if (!OPENID_RE.test(openid)) {
    throw new Error("invalid openid");
  }
  return { chatType, openid };
}

export function parseModeFlag(parseMode: unknown): boolean {
  if (parseMode === undefined || parseMode === null) {
    return false;
  }
  if (typeof parseMode !== "string") {
    throw new Error("invalid parse_mode");
  }
  const mode = parseMode.trim().toLowerCase();
  if (mode === "") {
    return false;
  }
  if (mode === "markdown" || mode === "markdownv2") {
    return true;
  }
  throw new Error("unsupported parse_mode");
}

export function extractEventTarget(eventType: string | null, d: unknown): ExtractedEventTarget {
  if (!isRecord(d)) {
    return { chatId: null, replyTarget: null, msgId: null };
  }
  let msgId: string | null = typeof d.id === "string" && d.id.length > 0 ? d.id : null;
  let openid: unknown;
  let kind: ChatType | null = null;
  let prefix = "";

  if (eventType === "C2C_MESSAGE_CREATE") {
    const author = isRecord(d.author) ? d.author : {};
    openid = author.user_openid;
    kind = "private";
  } else if (eventType === "GROUP_AT_MESSAGE_CREATE") {
    openid = d.group_openid;
    kind = "group";
    prefix = "group:";
  } else if (eventType === "FRIEND_ADD") {
    openid = d.openid;
    msgId = null;
  } else if (eventType === "GROUP_ADD_ROBOT") {
    openid = d.group_openid;
    prefix = "group:";
    msgId = null;
  } else {
    return { chatId: null, replyTarget: null, msgId: null };
  }

  if (typeof openid !== "string" || !OPENID_RE.test(openid)) {
    return { chatId: null, replyTarget: null, msgId: null };
  }

  const replyTarget: Target | null = kind && msgId ? { chatType: kind, openid } : null;
  return { chatId: prefix + openid, replyTarget, msgId };
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

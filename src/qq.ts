export const API_BASE = "https://api.bot.qq.com";
export const OPENID_RE = /^[A-Za-z0-9_-]{1,128}$/;
export const MAX_MESSAGE = 2000;
export const MAX_MESSAGE_BYTES = 8000;
export const MAX_MESSAGE_CHUNKS = 5;

const URL_BLOCK_ERR_CODE = 40054010;
const RATE_LIMIT_ERR_CODES = new Set([100001, 22009, 304003, 304004, 304005, 304023, 304024, 40054002, 40054003, 40054004]);
const encoder = new TextEncoder();

export type ChatType = "private" | "group";
export type ParseMode = "plain" | "markdown" | "html";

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
  eventId?: string;
  msgSeq?: number;
  keyboard?: Record<string, unknown>;
}

export interface SendPhotoOptions {
  appId: string;
  appSecret: string;
  chatType: ChatType;
  openid: string;
  photoUrl?: string;
  photoBase64?: string;
  caption?: string;
  msgId?: string;
  eventId?: string;
}

export interface DeleteMessageOptions {
  appId: string;
  appSecret: string;
  chatType: ChatType;
  openid: string;
  messageId: string;
}

export interface QQMessageResult {
  id: string;
  timestamp?: string;
}

export interface ExtractedEventTarget {
  chatId: string | null;
  replyTarget: Target | null;
  msgId: string | null;
  eventId: string | null;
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

export function isRateLimitError(err: unknown): boolean {
  return (
    err instanceof UpstreamError &&
    (err.status === 429 || (err.errCode !== undefined && RATE_LIMIT_ERR_CODES.has(err.errCode)))
  );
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

export function nextMsgSeq(): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return (buf[0] & 0x3fffffff) || 1;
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

async function withAutoRefresh<T>(
  appId: string,
  appSecret: string,
  fn: (token: string) => Promise<T>,
): Promise<T> {
  const { token, fromCache } = await getAccessToken(appId, appSecret);
  try {
    return await fn(token);
  } catch (err) {
    if (
      fromCache &&
      err instanceof UpstreamError &&
      (err.status === 401 || err.errCode === 11241 || err.errCode === 11242)
    ) {
      const fresh = await getAccessToken(appId, appSecret);
      return await fn(fresh.token);
    }
    throw err;
  }
}

export async function sendMessage(opts: SendMessageOptions): Promise<QQMessageResult> {
  try {
    return await withAutoRefresh(opts.appId, opts.appSecret, (token) => postMessageWithToken(opts, token));
  } catch (err) {
    if (err instanceof UpstreamError && err.errCode === URL_BLOCK_ERR_CODE) {
      const sanitized = defangUrls(opts.text);
      if (sanitized !== opts.text) {
        const retryOpts: SendMessageOptions = {
          ...opts,
          text: sanitized,
          msgSeq: opts.msgSeq !== undefined ? opts.msgSeq + 1000 : nextMsgSeq(),
        };
        return await withAutoRefresh(opts.appId, opts.appSecret, (token) => postMessageWithToken(retryOpts, token));
      }
    }
    throw err;
  }
}

export async function sendMessageChunks(
  opts: Omit<SendMessageOptions, "text" | "msgSeq">,
  chunks: string[],
): Promise<QQMessageResult[]> {
  const baseSeq = nextMsgSeq();
  const results: QQMessageResult[] = [];
  for (let i = 0; i < chunks.length; i++) {
    const res = await sendMessage({
      ...opts,
      text: chunks[i],
      msgSeq: baseSeq + i,
      // Only attach keyboard to the last chunk when chunked.
      keyboard: i === chunks.length - 1 ? opts.keyboard : undefined,
    });
    results.push(res);
  }
  return results;
}

export async function sendPhoto(opts: SendPhotoOptions): Promise<QQMessageResult> {
  const route = opts.chatType === "group" ? "groups" : "users";
  const uploadPayload: Record<string, unknown> = {
    file_type: 1,
    srv_send_msg: false,
  };
  if (opts.photoBase64) {
    uploadPayload.file_data = opts.photoBase64;
  } else if (opts.photoUrl) {
    uploadPayload.url = opts.photoUrl;
  } else {
    throw new Error("missing photo source");
  }

  const fileInfo = await withAutoRefresh(opts.appId, opts.appSecret, async (token) => {
    const response = await fetch(`${API_BASE}/v2/${route}/${opts.openid}/files`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        Authorization: `QQBot ${token}`,
      },
      body: JSON.stringify(uploadPayload),
      signal: AbortSignal.timeout(15_000),
    });

    const data = await parseUpstreamResponse(response, opts.appId, token);
    if (typeof data.file_info !== "string" || data.file_info.length === 0) {
      throw new UpstreamError("missing_file_info", {
        status: response.status,
        traceId: response.headers.get("X-Tps-trace-ID") ?? undefined,
      });
    }
    return data.file_info;
  });

  const sendMedia = (caption: string | undefined, seq: number) =>
    withAutoRefresh(opts.appId, opts.appSecret, async (token) => {
      const payload: Record<string, unknown> = {
        msg_type: 7,
        media: { file_info: fileInfo },
        msg_seq: seq,
      };
      if (caption) {
        payload.content = caption;
      }
      if (opts.msgId) {
        payload.msg_id = opts.msgId;
      } else if (opts.eventId) {
        payload.event_id = opts.eventId;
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

      const data = await parseUpstreamResponse(response, opts.appId, token);
      if (typeof data.id !== "string" || data.id.length === 0) {
        throw new UpstreamError("api_error", {
          status: response.status,
          traceId: response.headers.get("X-Tps-trace-ID") ?? undefined,
        });
      }
      return {
        id: data.id,
        timestamp: typeof data.timestamp === "string" ? data.timestamp : undefined,
      };
    });

  const seq = nextMsgSeq();
  try {
    return await sendMedia(opts.caption, seq);
  } catch (err) {
    if (opts.caption && err instanceof UpstreamError && err.errCode === URL_BLOCK_ERR_CODE) {
      const sanitized = defangUrls(opts.caption);
      if (sanitized !== opts.caption) {
        return await sendMedia(sanitized, seq + 1000);
      }
    }
    throw err;
  }
}

export async function deleteMessage(opts: DeleteMessageOptions): Promise<boolean> {
  const route = opts.chatType === "group" ? "groups" : "users";
  return await withAutoRefresh(opts.appId, opts.appSecret, async (token) => {
    const response = await fetch(
      `${API_BASE}/v2/${route}/${opts.openid}/messages/${encodeURIComponent(opts.messageId)}`,
      {
        method: "DELETE",
        headers: {
          Authorization: `QQBot ${token}`,
        },
        signal: AbortSignal.timeout(15_000),
      },
    );

    if (response.status === 204) {
      return true;
    }

    const headerTraceId = response.headers.get("X-Tps-trace-ID") ?? undefined;
    const raw = await response.text().catch(() => "");
    let parsed: unknown = null;
    if (raw.length > 0) {
      try {
        parsed = JSON.parse(raw);
      } catch {
        parsed = null;
      }
    }

    if (!response.ok) {
      if (response.status === 401) {
        invalidateToken(opts.appId, token);
      }
      const errCode = isRecord(parsed) ? (parsed.err_code ?? parsed.code) : undefined;
      const traceId = (isRecord(parsed) && typeof parsed.trace_id === "string" ? parsed.trace_id : undefined) ?? headerTraceId;
      if (errCode === 11241 || errCode === 11242) {
        invalidateToken(opts.appId, token);
      }
      throw new UpstreamError("http_error", { status: response.status, errCode, traceId });
    }

    if (isRecord(parsed)) {
      const errCode = parsed.err_code ?? parsed.code;
      const traceId = (typeof parsed.trace_id === "string" ? parsed.trace_id : undefined) ?? headerTraceId;
      if (errCode === 11241 || errCode === 11242) {
        invalidateToken(opts.appId, token);
      }
      if (errCode !== undefined && errCode !== null && errCode !== 0) {
        throw new UpstreamError("api_error", { status: response.status, errCode, traceId });
      }
    }

    return true;
  });
}

async function postMessageWithToken(opts: SendMessageOptions, token: string): Promise<QQMessageResult> {
  const route = opts.chatType === "group" ? "groups" : "users";
  const payload: Record<string, unknown> = {
    msg_seq: opts.msgSeq ?? nextMsgSeq(),
  };
  if (opts.msgId) {
    payload.msg_id = opts.msgId;
  } else if (opts.eventId) {
    payload.event_id = opts.eventId;
  }
  if (opts.markdown) {
    payload.msg_type = 2;
    payload.markdown = { content: opts.text };
    if (opts.keyboard) {
      payload.keyboard = opts.keyboard;
    }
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

  const result = await parseUpstreamResponse(response, opts.appId, token);
  const headerTraceId = response.headers.get("X-Tps-trace-ID") ?? undefined;
  const traceId = (typeof result.trace_id === "string" ? result.trace_id : undefined) ?? headerTraceId;

  if (typeof result.id !== "string" || result.id.length === 0) {
    throw new UpstreamError("api_error", { status: response.status, traceId });
  }

  return {
    id: result.id,
    timestamp: typeof result.timestamp === "string" ? result.timestamp : undefined,
  };
}

async function parseUpstreamResponse(
  response: Response,
  appId: string,
  token: string,
): Promise<Record<string, unknown>> {
  const headerTraceId = response.headers.get("X-Tps-trace-ID") ?? undefined;
  const result: unknown = await response.json().catch(() => null);

  if (!response.ok) {
    if (response.status === 401) {
      invalidateToken(appId, token);
    }
    const errCode = isRecord(result) ? (result.err_code ?? result.code) : undefined;
    const traceId = (isRecord(result) && typeof result.trace_id === "string" ? result.trace_id : undefined) ?? headerTraceId;
    if (errCode === 11241 || errCode === 11242) {
      invalidateToken(appId, token);
    }
    throw new UpstreamError("http_error", { status: response.status, errCode, traceId });
  }

  if (!isRecord(result)) {
    throw new UpstreamError("invalid_json", { status: response.status, traceId: headerTraceId });
  }

  const errCode = result.err_code ?? result.code;
  const traceId = (typeof result.trace_id === "string" ? result.trace_id : undefined) ?? headerTraceId;
  if (errCode === 11241 || errCode === 11242) {
    invalidateToken(appId, token);
  }

  const hasErr = errCode !== undefined && errCode !== null && errCode !== 0;
  if (response.status !== 200 || hasErr) {
    throw new UpstreamError("api_error", { status: response.status, errCode, traceId });
  }

  return result;
}

export function defangUrls(text: string): string {
  // 1. Defang Markdown links [label](https://...) first to avoid dangling brackets.
  let out = text.replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/gi, (_m, label: string, url: string) => {
    return `${label} (${defangSingleUrl(url)})`;
  });
  // 2. Defang explicit http(s):// URLs.
  out = out.replace(/https?:\/\/[^\s<>"')\]}]+/gi, (match) => defangSingleUrl(match));
  // 3. Defang bare domains (e.g., t.cn/abc, www.example.com/x) without touching decimals like 12.34.
  out = out.replace(
    /(?<![A-Za-z0-9_@·])((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})(?::\d{1,5})?(?:\/[^\s<>"')\]}]*)?/g,
    (match, host: string) => {
      const defangedHost = host.replace(/\./g, "·");
      return defangedHost + match.slice(host.length);
    },
  );
  return out;
}

function defangSingleUrl(url: string): string {
  const withoutScheme = url.replace(/^https?:\/\//i, "");
  const slashIdx = withoutScheme.search(/[/?#]/);
  const host = slashIdx === -1 ? withoutScheme : withoutScheme.slice(0, slashIdx);
  const rest = slashIdx === -1 ? "" : withoutScheme.slice(slashIdx);
  return host.replace(/\./g, "·") + rest;
}

export function htmlToMarkdown(html: string): string {
  let text = html;
  text = text.replace(/<br\s*\/?>/gi, "\n");
  text = text.replace(/<pre[^>]*>\s*<code[^>]*>([\s\S]*?)<\/code>\s*<\/pre>/gi, (_m, code: string) => {
    return `\n\`\`\`\n${unescapeHtml(code.trim())}\n\`\`\`\n`;
  });
  text = text.replace(/<pre[^>]*>([\s\S]*?)<\/pre>/gi, (_m, code: string) => {
    return `\n\`\`\`\n${unescapeHtml(code.trim())}\n\`\`\`\n`;
  });
  text = text.replace(/<a\s+[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (_m, href: string, label: string) => {
    const cleanLabel = stripHtmlTags(label).trim();
    const cleanHref = unescapeHtml(href.trim());
    return cleanLabel && cleanLabel !== cleanHref ? `[${cleanLabel}](${cleanHref})` : cleanHref;
  });
  text = text.replace(/<(?:b|strong)\b[^>]*>([\s\S]*?)<\/(?:b|strong)>/gi, "**$1**");
  text = text.replace(/<(?:i|em)\b[^>]*>([\s\S]*?)<\/(?:i|em)>/gi, "*$1*");
  text = text.replace(/<(?:s|strike|del)\b[^>]*>([\s\S]*?)<\/(?:s|strike|del)>/gi, "~~$1~~");
  text = text.replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, "`$1`");
  text = text.replace(/<blockquote\b[^>]*>([\s\S]*?)<\/blockquote>/gi, (_m, inner: string) => {
    return inner
      .trim()
      .split("\n")
      .map((line) => `> ${line}`)
      .join("\n");
  });
  text = stripHtmlTags(text);
  return unescapeHtml(text).trim();
}

function stripHtmlTags(input: string): string {
  return input.replace(/<\/?[A-Za-z][A-Za-z0-9-]*(?:\s+[^>]*)?>/g, "");
}

function unescapeHtml(input: string): string {
  return input
    .replace(/&nbsp;/gi, " ")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&amp;/gi, "&");
}

export function splitMessage(
  text: string,
  maxChars = MAX_MESSAGE,
  maxBytes = MAX_MESSAGE_BYTES,
  maxChunks = MAX_MESSAGE_CHUNKS,
): string[] | null {
  if (text.length <= maxChars && encoder.encode(text).byteLength <= maxBytes) {
    return [text];
  }

  const chunks: string[] = [];
  let offset = 0;

  while (offset < text.length) {
    if (chunks.length >= maxChunks) {
      return null;
    }

    let end = offset;
    let bytes = 0;
    let chars = 0;

    while (end < text.length) {
      const cp = text.codePointAt(end)!;
      const charLen = cp > 0xffff ? 2 : 1;
      const byteLen = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;
      if (chars + charLen > maxChars || bytes + byteLen > maxBytes) {
        break;
      }
      end += charLen;
      chars += charLen;
      bytes += byteLen;
    }

    if (end === offset) {
      return null;
    }

    let cut = end;
    if (end < text.length) {
      const minSoftBreak = offset + Math.floor((end - offset) / 2);
      const lastNewline = text.lastIndexOf("\n", end - 1);
      if (lastNewline >= minSoftBreak) {
        cut = lastNewline + 1;
      } else {
        const lastSpace = text.lastIndexOf(" ", end - 1);
        if (lastSpace >= minSoftBreak) {
          cut = lastSpace + 1;
        }
      }
    }

    const piece = text.slice(offset, cut).trimEnd();
    if (piece.length > 0) {
      chunks.push(piece);
    }
    offset = cut;
    while (offset < text.length && text[offset] === "\n" && cut < end) {
      offset++;
    }
  }

  return chunks.length > 0 && chunks.length <= maxChunks ? chunks : null;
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

export function parseMode(parseModeValue: unknown): ParseMode {
  if (parseModeValue === undefined || parseModeValue === null) {
    return "plain";
  }
  if (typeof parseModeValue !== "string") {
    throw new Error("invalid parse_mode");
  }
  const mode = parseModeValue.trim().toLowerCase();
  if (mode === "") {
    return "plain";
  }
  if (mode === "markdown" || mode === "markdownv2") {
    return "markdown";
  }
  if (mode === "html") {
    return "html";
  }
  throw new Error("unsupported parse_mode");
}

export function extractEventTarget(
  eventType: string | null,
  d: unknown,
  topLevelEventId?: string | null,
): ExtractedEventTarget {
  if (!isRecord(d)) {
    return { chatId: null, replyTarget: null, msgId: null, eventId: null };
  }
  const validEventId = typeof topLevelEventId === "string" && topLevelEventId.length > 0 ? topLevelEventId : null;
  let msgId: string | null = typeof d.id === "string" && d.id.length > 0 ? d.id : null;
  let eventId: string | null = null;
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
    kind = "private";
    msgId = null;
    eventId = validEventId;
  } else if (eventType === "GROUP_ADD_ROBOT") {
    openid = d.group_openid;
    kind = "group";
    prefix = "group:";
    msgId = null;
    eventId = validEventId;
  } else if (eventType === "C2C_MSG_REJECT" || eventType === "C2C_MSG_RECEIVE") {
    openid = d.openid;
    msgId = null;
  } else {
    return { chatId: null, replyTarget: null, msgId: null, eventId: null };
  }

  if (typeof openid !== "string" || !OPENID_RE.test(openid)) {
    return { chatId: null, replyTarget: null, msgId: null, eventId: null };
  }

  const replyTarget: Target | null = kind && (msgId || eventId) ? { chatType: kind, openid } : null;
  return { chatId: prefix + openid, replyTarget, msgId, eventId };
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

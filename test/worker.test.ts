import { env } from "cloudflare:workers";
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  bytesToHex,
  ed25519PublicKeyRaw,
  ed25519Sign,
  ed25519Verify,
  getWebhookKeyPair,
  hexToBytes,
  resetKeyCache,
  webhookSeed,
} from "../src/ed25519";
import worker, { resetWebhookDedupe } from "../src/index";
import { defangUrls, htmlToMarkdown, resetTokenCache, splitMessage } from "../src/qq";

const BASE = "https://push.9527.tr/bot123456:test-bot-token";
const ENDPOINT = `${BASE}/sendMessage`;
const WEBHOOK_URL = "https://push.9527.tr/qqbot/webhook";
const encoder = new TextEncoder();

function nowTimestamp(): string {
  return String(Math.floor(Date.now() / 1000));
}

async function dispatch(request: Request, overrideEnv?: Partial<Env>): Promise<Response> {
  const ctx = createExecutionContext();
  const res = await worker.fetch(request, { ...env, ...overrideEnv }, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

function postJson(url: string, payload: unknown, headers?: Record<string, string>): Request {
  return new Request(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(payload),
  });
}

function makeWebhookRequest(
  payload: unknown,
  opts?: { secret?: string; timestamp?: string; headers?: Record<string, string> },
): Request {
  const raw = JSON.stringify(payload);
  const ts = opts?.timestamp ?? nowTimestamp();
  const seed = webhookSeed(opts?.secret ?? env.QQBOT_APP_SECRET);
  const sig = bytesToHex(ed25519Sign(seed, encoder.encode(ts + raw)));
  return new Request(WEBHOOK_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Signature-Ed25519": sig,
      "X-Signature-Timestamp": ts,
      "X-Bot-Appid": env.QQBOT_APP_ID,
      ...opts?.headers,
    },
    body: raw,
  });
}

describe("Ed25519 native crypto & key cache", () => {
  afterEach(() => {
    resetKeyCache();
  });

  it("matches RFC 8032 test vector", () => {
    const seed = hexToBytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")!;
    const expectedPub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const expectedSig =
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    expect(bytesToHex(ed25519PublicKeyRaw(seed))).toBe(expectedPub);
    const sig = ed25519Sign(seed, new Uint8Array());
    expect(bytesToHex(sig)).toBe(expectedSig);
    expect(ed25519Verify(seed, new Uint8Array(), sig)).toBe(true);
    expect(ed25519Verify(seed, encoder.encode("x"), sig)).toBe(false);
  });

  it("matches QQ official webhook signature vectors and caches KeyObjects", () => {
    const seed = webhookSeed("naOC0ocQE3shWLAfffVLB1rhYPG7");
    expect(new TextDecoder().decode(seed)).toBe("naOC0ocQE3shWLAfffVLB1rhYPG7naOC");
    expect(Array.from(ed25519PublicKeyRaw(seed))).toEqual([
      215, 195, 98, 254, 120, 174, 248, 31, 242, 50, 135, 180, 147, 98, 139, 93,
      176, 42, 60, 79, 227, 11, 33, 94, 77, 25, 96, 155, 93, 118, 103, 58,
    ]);

    const validationSig = bytesToHex(
      ed25519Sign(webhookSeed("DG5g3B4j9X2KOErG"), encoder.encode("1725442341Arq0D5A61EgUu4OxUvOp")),
    );
    expect(validationSig.startsWith("87befc99c42c651b3aac0278e71ada33")).toBe(true);

    const k1 = getWebhookKeyPair("cached-secret");
    const k2 = getWebhookKeyPair("cached-secret");
    expect(k1).toBe(k2);
  });
});

describe("Text & protocol utilities", () => {
  it("defangs URLs and bare domains without mangling decimals", () => {
    const input = "金额 12.34 元，详情 https://bank.example.cn/p?id=1 或 t.cn/abc，版本 v4.1";
    const out = defangUrls(input);
    expect(out).toBe("金额 12.34 元，详情 bank·example·cn/p?id=1 或 t·cn/abc，版本 v4.1");
  });

  it("converts Telegram HTML to Markdown cleanly", () => {
    const html = '<b>验证码</b>: <code>123456</code><br><i>有效</i> <a href="https://a.com">查看</a> &amp; <s>旧</s>';
    expect(htmlToMarkdown(html)).toBe("**验证码**: `123456`\n*有效* [查看](https://a.com) & ~~旧~~");
  });

  it("splits long text along newline boundaries and rejects oversized payloads", () => {
    const line = "a".repeat(900);
    const text = `${line}\n${line}\n${line}`;
    const chunks = splitMessage(text, 2000, 8000, 5);
    expect(chunks).toHaveLength(2);
    expect(chunks![0]).toBe(`${line}\n${line}`);
    expect(chunks![1]).toBe(line);

    expect(splitMessage("x".repeat(12000), 2000, 8000, 5)).toBeNull();
  });
});

describe("QQ Bot Relay Worker", () => {
  let fetchSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    resetTokenCache();
    resetWebhookDedupe();
    fetchSpy = vi.spyOn(globalThis, "fetch");
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetTokenCache();
    resetWebhookDedupe();
  });

  function mockQQSuccess(msgId = "ROBOT1.0_test") {
    const calls: Array<{ url: string; method: string; body: Record<string, unknown>; headers: Headers }> = [];
    let counter = 0;
    fetchSpy.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? "GET";
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      const headers = new Headers(init?.headers);
      calls.push({ url, method, body, headers });

      if (url.endsWith("/app/getAppAccessToken")) {
        return Response.json({ access_token: "qq-v2-token", expires_in: "7200" });
      }
      if (url.endsWith("/files")) {
        return Response.json({ file_info: "FILE_INFO_XYZ" });
      }
      if (method === "DELETE") {
        return new Response(null, { status: 204 });
      }
      counter++;
      const id = counter === 1 ? msgId : `${msgId}_${counter}`;
      return Response.json({ id, timestamp: "2026-12-15T12:00:00+08:00" });
    });
    return calls;
  }

  it("responds to health checks and getMe", async () => {
    const res = await dispatch(new Request("https://push.9527.tr/healthz"));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, service: "qqbot", version: "4.2" });
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");

    const meRes = await dispatch(new Request(`${BASE}/getMe`));
    expect(meRes.status).toBe(200);
    expect(await meRes.json()).toEqual({
      ok: true,
      result: { id: 0, is_bot: true, first_name: "QQBot", username: "qqbot_test-app-id" },
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("sends plain text c2c message, form-urlencoded, query GET, and HTML mode", async () => {
    const calls = mockQQSuccess();

    const jsonRes = await dispatch(
      postJson(ENDPOINT, {
        chat_id: "A1B2C3D4",
        text: "验证码 123456",
        reply_to_message_id: "ORIG_MSG_1",
      }),
    );
    expect(jsonRes.status).toBe(200);
    expect(calls[1].body.msg_id).toBe("ORIG_MSG_1");
    expect(calls[1].body.content).toBe("验证码 123456");

    // Form-urlencoded + HTML mode
    const formRes = await dispatch(
      new Request(ENDPOINT, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          chat_id: "group:GRP_1",
          text: "<b>告警</b>: CPU 99%",
          parse_mode: "HTML",
        }),
      }),
    );
    expect(formRes.status).toBe(200);
    expect(calls[2].url).toBe("https://api.bot.qq.com/v2/groups/GRP_1/messages");
    expect(calls[2].body.msg_type).toBe(2);
    expect(calls[2].body.markdown).toEqual({ content: "**告警**: CPU 99%" });

    // GET query string
    const getRes = await dispatch(new Request(`${ENDPOINT}?chat_id=U2&text=hello+from+get`));
    expect(getRes.status).toBe(200);
    expect(calls[3].body.content).toBe("hello from get");

    // multipart/form-data with empty msg_id falling back to long reply_to_message_id
    const longReplyId = `ROBOT1.0_${"x".repeat(150)}`;
    const formData = new FormData();
    formData.set("chat_id", "U3");
    formData.set("text", "multipart ok");
    formData.set("msg_id", "");
    formData.set("reply_to_message_id", longReplyId);
    const mpRes = await dispatch(new Request(ENDPOINT, { method: "POST", body: formData }));
    expect(mpRes.status).toBe(200);
    expect(calls[4].body.content).toBe("multipart ok");
    expect(calls[4].body.msg_id).toBe(longReplyId);
  });

  it("passes through keyboard and event_id on markdown sendMessage", async () => {
    const calls = mockQQSuccess();
    const keyboard = { content: { rows: [] } };
    const res = await dispatch(
      postJson(ENDPOINT, {
        chat_id: "U1",
        text: "# 标题",
        parse_mode: "markdown",
        event_id: "EVT_1",
        keyboard,
      }),
    );
    expect(res.status).toBe(200);
    expect(calls[1].body.event_id).toBe("EVT_1");
    expect(calls[1].body.keyboard).toEqual(keyboard);
  });

  it("auto-defangs URLs and retries once on QQ err_code 40054010", async () => {
    const sentTexts: string[] = [];
    let attempt = 0;
    fetchSpy.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/app/getAppAccessToken")) {
        return Response.json({ access_token: "tok", expires_in: 7200 });
      }
      const body = JSON.parse(String(init?.body)) as { content: string };
      sentTexts.push(body.content);
      attempt++;
      if (attempt === 1) {
        return Response.json({ err_code: 40054010, message: "url not allowed" }, { status: 400 });
      }
      return Response.json({ id: "MSG_OK" });
    });

    const res = await dispatch(
      postJson(ENDPOINT, { chat_id: "U1", text: "验证码 8888 详情 https://bank.cn/u" }),
    );
    expect(res.status).toBe(200);
    expect(sentTexts).toEqual([
      "验证码 8888 详情 https://bank.cn/u",
      "验证码 8888 详情 bank·cn/u",
    ]);
  });

  it("auto-chunks long messages with incrementing msg_seq and returns message_ids", async () => {
    const calls = mockQQSuccess("MSG_PART");
    const longText = `${"A".repeat(1500)}\n${"B".repeat(1500)}`;
    const res = await dispatch(postJson(ENDPOINT, { chat_id: "U1", text: longText }));
    expect(res.status).toBe(200);
    const data = (await res.json()) as { result: { message_id: string; message_ids: string[] } };
    expect(data.result.message_ids).toEqual(["MSG_PART", "MSG_PART_2"]);
    expect(data.result.message_id).toBe("MSG_PART_2");
    expect(calls[1].body.content).toBe("A".repeat(1500));
    expect(calls[2].body.content).toBe("B".repeat(1500));
    expect(Number(calls[2].body.msg_seq)).toBe(Number(calls[1].body.msg_seq) + 1);
  });

  it("supports sendPhoto via two-step QQ files + media message API", async () => {
    const calls = mockQQSuccess("MSG_PHOTO");
    const res = await dispatch(
      postJson(`${BASE}/sendPhoto`, {
        chat_id: "U1",
        photo: "https://example.com/pic.png",
        caption: "监控截图",
      }),
    );
    expect(res.status).toBe(200);
    expect(calls[1].url).toBe("https://api.bot.qq.com/v2/users/U1/files");
    expect(calls[1].body).toEqual({ file_type: 1, url: "https://example.com/pic.png", srv_send_msg: false });
    expect(calls[2].url).toBe("https://api.bot.qq.com/v2/users/U1/messages");
    expect(calls[2].body.msg_type).toBe(7);
    expect(calls[2].body.media).toEqual({ file_info: "FILE_INFO_XYZ" });
    expect(calls[2].body.content).toBe("监控截图");

    // Direct multipart binary file upload -> base64 file_data
    const photoForm = new FormData();
    photoForm.set("chat_id", "U2");
    photoForm.set("photo", new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], "pic.png", { type: "image/png" }));
    photoForm.set("caption", "二进制图片");
    const uploadRes = await dispatch(new Request(`${BASE}/sendPhoto`, { method: "POST", body: photoForm }));
    expect(uploadRes.status).toBe(200);
    expect(calls[3].url).toBe("https://api.bot.qq.com/v2/users/U2/files");
    expect(calls[3].body).toEqual({ file_type: 1, file_data: "iVBORw==", srv_send_msg: false });
    expect(calls[4].body.content).toBe("二进制图片");
  });

  it("returns structured JSON 500 on unexpected runtime errors", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(crypto.subtle, "digest").mockRejectedValueOnce(new Error("boom"));
    const res = await dispatch(postJson(ENDPOINT, { chat_id: "U1", text: "hi" }));
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ ok: false, error_code: 500, description: "Internal Server Error" });
    expect(errSpy).toHaveBeenCalled();
  });

  it("supports deleteMessage via QQ DELETE endpoint", async () => {
    const calls = mockQQSuccess();
    const res = await dispatch(
      postJson(`${BASE}/deleteMessage`, {
        chat_id: "group:G1",
        message_id: "ROBOT1.0_abc",
      }),
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, result: true });
    expect(calls[1].method).toBe("DELETE");
    expect(calls[1].url).toBe("https://api.bot.qq.com/v2/groups/G1/messages/ROBOT1.0_abc");
  });

  it("maps upstream rate limits to 429 and exposes safe err_code on 502", async () => {
    fetchSpy.mockImplementation(async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/app/getAppAccessToken")) {
        return Response.json({ access_token: "tok", expires_in: 7200 });
      }
      return Response.json({ err_code: 304023, message: "rate limited" }, { status: 429 });
    });

    const rateRes = await dispatch(postJson(ENDPOINT, { chat_id: "U1", text: "hi" }));
    expect(rateRes.status).toBe(429);
    const rateJson = (await rateRes.json()) as { description: string };
    expect(rateJson.description).toContain("err_code=304023");

    resetTokenCache();
    fetchSpy.mockResolvedValue(Response.json({ code: 100016, message: "invalid secret" }));
    const errRes = await dispatch(postJson(ENDPOINT, { chat_id: "U1", text: "super-secret-sms" }));
    expect(errRes.status).toBe(502);
    const errText = await errRes.text();
    expect(errText).toContain("err_code=100016");
    expect(errText).not.toContain("super-secret-sms");
  });

  it("validates auth, payloads, and limits", async () => {
    expect((await dispatch(postJson("https://push.9527.tr/botwrong/sendMessage", { chat_id: "U1", text: "hi" }))).status).toBe(401);
    expect((await dispatch(new Request(`${BASE}/unknownMethod`))).status).toBe(404);
    expect((await dispatch(new Request(ENDPOINT, { method: "POST", headers: { "Content-Type": "text/plain" }, body: "{}" }))).status).toBe(415);
    expect((await dispatch(postJson(ENDPOINT, { chat_id: "../evil", text: "hi" }))).status).toBe(400);
    expect((await dispatch(postJson(ENDPOINT, { chat_id: "U1", text: "hi", parse_mode: "xml" }))).status).toBe(400);
    expect((await dispatch(postJson(ENDPOINT, { chat_id: "U1", text: "x".repeat(12000) }))).status).toBe(413);
    expect((await dispatch(postJson(`${BASE}/sendPhoto`, { chat_id: "U1", photo: "ftp://bad" }))).status).toBe(400);
    expect((await dispatch(postJson(`${BASE}/deleteMessage`, { chat_id: "U1", message_id: "../bad" }))).status).toBe(400);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("refreshes cached token automatically once on 401", async () => {
    let tokenCount = 0;
    let sendCount = 0;
    fetchSpy.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/app/getAppAccessToken")) {
        tokenCount++;
        return Response.json({ access_token: `tok-${tokenCount}`, expires_in: 7200 });
      }
      sendCount++;
      const auth = new Headers(init?.headers).get("Authorization");
      if (sendCount === 2 && auth === "QQBot tok-1") {
        return Response.json({ err_code: 11241, message: "bad token" }, { status: 401 });
      }
      return Response.json({ id: `MSG_${sendCount}` });
    });

    expect((await dispatch(postJson(ENDPOINT, { chat_id: "U1", text: "first" }))).status).toBe(200);
    expect((await dispatch(postJson(ENDPOINT, { chat_id: "U1", text: "second" }))).status).toBe(200);
    expect(tokenCount).toBe(2);
    expect(sendCount).toBe(3);
  });

  it("answers op=13 validation and rejects stale timestamps or bad signatures", async () => {
    const req = makeWebhookRequest({
      op: 13,
      d: { plain_token: "Arq0D5A61EgUu4OxUvOp", event_ts: "1725442341" },
    });
    const res = await dispatch(req);
    expect(res.status).toBe(200);
    const data = (await res.json()) as { plain_token: string; signature: string };
    expect(data.plain_token).toBe("Arq0D5A61EgUu4OxUvOp");
    const expected = bytesToHex(
      ed25519Sign(webhookSeed(env.QQBOT_APP_SECRET), encoder.encode("1725442341Arq0D5A61EgUu4OxUvOp")),
    );
    expect(data.signature).toBe(expected);

    // Stale timestamp (> 300s drift) rejected
    const staleReq = makeWebhookRequest(
      { op: 13, d: { plain_token: "abc", event_ts: "1" } },
      { timestamp: "1700000000" },
    );
    expect((await dispatch(staleReq)).status).toBe(401);
    expect((await dispatch(makeWebhookRequest({ op: 13, d: {} }, { secret: "wrong" }))).status).toBe(401);
    expect((await dispatch(makeWebhookRequest({ op: 13, d: {} }, { headers: { "X-Bot-Appid": "other" } }))).status).toBe(401);
  });

  it("acks with {op:12, d:{}}, deduplicates retries, and replies via event_id on FRIEND_ADD / GROUP_ADD_ROBOT", async () => {
    const calls = mockQQSuccess();
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    // 1. C2C message + duplicate retry
    const c2cPayload = {
      id: "EVT_C2C_1",
      op: 0,
      t: "C2C_MESSAGE_CREATE",
      d: { id: "MSG_1", content: "secret-content", author: { user_openid: "USER_9" } },
    };
    const r1 = await dispatch(makeWebhookRequest(c2cPayload));
    expect(r1.status).toBe(200);
    expect(await r1.json()).toEqual({ op: 12, d: {} });

    // Retry with same top-level event id must NOT send a duplicate reply
    const r1Dup = await dispatch(makeWebhookRequest(c2cPayload));
    expect(r1Dup.status).toBe(200);
    expect(await r1Dup.json()).toEqual({ op: 12, d: {} });
    expect(calls).toHaveLength(2); // 1 token + 1 reply only

    // 2. FRIEND_ADD replies using event_id
    const rFriend = await dispatch(
      makeWebhookRequest({
        id: "EVT_FRIEND_1",
        op: 0,
        t: "FRIEND_ADD",
        d: { openid: "NEW_FRIEND_1" },
      }),
    );
    expect(rFriend.status).toBe(200);
    expect(calls[2].url).toBe("https://api.bot.qq.com/v2/users/NEW_FRIEND_1/messages");
    expect(calls[2].body.event_id).toBe("EVT_FRIEND_1");
    expect(calls[2].body.msg_id).toBeUndefined();
    expect(calls[2].body.content).toBe("你的 chat_id：NEW_FRIEND_1");

    // 3. GROUP_ADD_ROBOT replies using event_id
    const rGroup = await dispatch(
      makeWebhookRequest({
        id: "EVT_GRP_ADD_1",
        op: 0,
        t: "GROUP_ADD_ROBOT",
        d: { group_openid: "NEW_GRP_1" },
      }),
    );
    expect(rGroup.status).toBe(200);
    expect(calls[3].url).toBe("https://api.bot.qq.com/v2/groups/NEW_GRP_1/messages");
    expect(calls[3].body.event_id).toBe("EVT_GRP_ADD_1");
    expect(calls[3].body.content).toBe("本群 chat_id：group:NEW_GRP_1");

    // 4. C2C_MSG_REJECT logs chat_id without sending a reply
    const rReject = await dispatch(
      makeWebhookRequest({
        id: "EVT_REJECT_1",
        op: 0,
        t: "C2C_MSG_REJECT",
        d: { openid: "USER_REJECTED" },
      }),
    );
    expect(rReject.status).toBe(200);
    expect(calls).toHaveLength(4);

    const logs = logSpy.mock.calls.flat().join("\n");
    expect(logs).toContain("USER_REJECTED");
    expect(logs).not.toContain("secret-content");
  });
});

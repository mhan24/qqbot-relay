import { env } from "cloudflare:workers";
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { bytesToHex, ed25519PublicKeyRaw, ed25519Sign, ed25519Verify, hexToBytes, webhookSeed } from "../src/ed25519";
import worker from "../src/index";
import { resetTokenCache } from "../src/qq";

const ENDPOINT = "https://push.9527.tr/bot123456:test-bot-token/sendMessage";
const WEBHOOK_URL = "https://push.9527.tr/qqbot/webhook";
const encoder = new TextEncoder();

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
  const ts = opts?.timestamp ?? "1725442341";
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

describe("Ed25519 native crypto", () => {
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

  it("matches QQ official webhook signature vectors", () => {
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
  });
});

describe("QQ Bot Relay Worker", () => {
  let fetchSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    resetTokenCache();
    fetchSpy = vi.spyOn(globalThis, "fetch");
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetTokenCache();
  });

  function mockQQSuccess(msgId = "ROBOT1.0_test") {
    const calls: Array<{ url: string; body: Record<string, unknown>; headers: Headers }> = [];
    fetchSpy.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      const headers = new Headers(init?.headers);
      calls.push({ url, body, headers });

      if (url.endsWith("/app/getAppAccessToken")) {
        return Response.json({ access_token: "qq-v2-token", expires_in: "7200" });
      }
      return Response.json({ id: msgId, timestamp: "2026-12-15T12:00:00+08:00" });
    });
    return calls;
  }

  it("responds to health checks", async () => {
    const res = await dispatch(new Request("https://push.9527.tr/healthz"));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, service: "qqbot", version: "4.0" });
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("sends plain text c2c message and caches token", async () => {
    const calls = mockQQSuccess();
    const res = await dispatch(
      postJson(ENDPOINT, {
        chat_id: "A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4",
        text: "验证码 123456",
      }),
    );

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      ok: true,
      result: {
        message_id: "ROBOT1.0_test",
        id: "ROBOT1.0_test",
        chat: { id: "A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4", type: "private" },
        timestamp: "2026-12-15T12:00:00+08:00",
      },
    });
    expect(calls).toHaveLength(2);
    expect(calls[0].url).toBe("https://api.bot.qq.com/app/getAppAccessToken");
    expect(calls[0].body).toEqual({ appId: "test-app-id", clientSecret: "test-app-secret" });
    expect(calls[1].url).toBe("https://api.bot.qq.com/v2/users/A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4/messages");
    expect(calls[1].body.msg_type).toBe(0);
    expect(calls[1].body.content).toBe("验证码 123456");
    expect(calls[1].headers.get("Authorization")).toBe("QQBot qq-v2-token");

    // Second send reuses cached token
    const res2 = await dispatch(postJson(ENDPOINT, { chat_id: "U2", text: "second" }));
    expect(res2.status).toBe(200);
    expect(calls).toHaveLength(3);
  });

  it("sends markdown message with URL-encoded token and group target", async () => {
    const calls = mockQQSuccess("ROBOT1.0_grp");
    const res = await dispatch(
      postJson("https://push.9527.tr/bot123456%3Atest-bot-token/sendMessage", {
        chat_id: "group:B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5",
        text: "**群告警**",
        parse_mode: "MarkdownV2",
      }),
    );

    expect(res.status).toBe(200);
    const data = (await res.json()) as { result: { chat: { id: string; type: string } } };
    expect(data.result.chat).toEqual({ id: "B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5", type: "group" });
    expect(calls[1].url).toBe("https://api.bot.qq.com/v2/groups/B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5/messages");
    expect(calls[1].body.msg_type).toBe(2);
    expect(calls[1].body.markdown).toEqual({ content: "**群告警**" });
    expect(calls[1].body.content).toBeUndefined();
  });

  it("rejects unauthorized, wrong method, and invalid routes", async () => {
    expect((await dispatch(postJson("https://push.9527.tr/botwrong/sendMessage", { chat_id: "U1", text: "hi" }))).status).toBe(401);
    expect((await dispatch(new Request("https://push.9527.tr/qqbot/send?msg=hi"))).status).toBe(404);
    expect((await dispatch(new Request(ENDPOINT))).status).toBe(405);
    expect((await dispatch(postJson("https://push.9527.tr/bot123456:test-bot-token/getMe", { chat_id: "U1", text: "hi" }))).status).toBe(404);
    expect((await dispatch(new Request(ENDPOINT, { method: "POST", headers: { "Content-Type": "text/plain" }, body: "{}" }))).status).toBe(415);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("validates payload fields and bounds", async () => {
    const badPayloads = [
      { chat_id: "../evil", text: "hi" },
      { chat_id: "channel:123", text: "hi" },
      { chat_id: true, text: "hi" },
      { chat_id: "A1B2", text: "   " },
      { chat_id: "A1B2", text: "hi", parse_mode: "html" },
      { chat_id: "A1B2", text: "\ud800" },
    ];
    for (const payload of badPayloads) {
      const res = await dispatch(postJson(ENDPOINT, payload));
      expect(res.status).toBe(400);
    }

    const brokenJson = await dispatch(
      new Request(ENDPOINT, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{broken",
      }),
    );
    expect(brokenJson.status).toBe(400);

    const tooLarge = await dispatch(
      new Request(ENDPOINT, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "x".repeat(9000),
      }),
    );
    expect(tooLarge.status).toBe(413);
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

    // Prime token cache
    expect((await dispatch(postJson(ENDPOINT, { chat_id: "U1", text: "first" }))).status).toBe(200);
    // Cached token rejected with 401 -> refreshes and succeeds
    const res = await dispatch(postJson(ENDPOINT, { chat_id: "U1", text: "second" }));
    expect(res.status).toBe(200);
    expect(tokenCount).toBe(2);
    expect(sendCount).toBe(3);
  });

  it("handles HTTP 200 token business error and redacts sensitive logs", async () => {
    fetchSpy.mockResolvedValue(Response.json({ code: 100016, message: "invalid secret" }));
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    const res = await dispatch(postJson(ENDPOINT, { chat_id: "U1", text: "super-secret-sms" }));
    expect(res.status).toBe(502);
    const bodyText = await res.text();
    const allLogs = [...logSpy.mock.calls, ...errSpy.mock.calls].flat().join("\n");

    expect(bodyText).not.toContain("super-secret-sms");
    expect(allLogs).not.toContain("123456:test-bot-token");
    expect(allLogs).not.toContain("super-secret-sms");
    expect(allLogs).toContain("/bot***/sendMessage");
    expect(allLogs).toContain("100016");
  });

  it("answers signed webhook op=13 validation", async () => {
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
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("rejects bad or missing webhook signatures and wrong appid", async () => {
    const payload = { op: 13, d: { plain_token: "abc", event_ts: "1" } };
    expect((await dispatch(makeWebhookRequest(payload, { secret: "wrong" }))).status).toBe(401);
    expect((await dispatch(postJson(WEBHOOK_URL, payload))).status).toBe(401);
    expect((await dispatch(makeWebhookRequest(payload, { headers: { "X-Bot-Appid": "other" } }))).status).toBe(401);
  });

  it("logs chat_id and passively replies on C2C and group @ webhook events", async () => {
    const calls = mockQQSuccess();
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    const c2cRes = await dispatch(
      makeWebhookRequest({
        op: 0,
        t: "C2C_MESSAGE_CREATE",
        d: { id: "MSG_1", content: "secret-content", author: { user_openid: "USER_OPENID_9" } },
      }),
    );
    expect(c2cRes.status).toBe(200);
    expect(await c2cRes.json()).toEqual({ op: 12 });

    const logs = logSpy.mock.calls.flat().join("\n");
    expect(logs).toContain("USER_OPENID_9");
    expect(logs).not.toContain("secret-content");
    expect(calls[1].body.msg_id).toBe("MSG_1");
    expect(calls[1].body.content).toBe("你的 chat_id：USER_OPENID_9");

    const grpRes = await dispatch(
      makeWebhookRequest({
        op: 0,
        t: "GROUP_AT_MESSAGE_CREATE",
        d: { id: "MSG_2", group_openid: "GROUP_9", author: { member_openid: "M1" } },
      }),
    );
    expect(grpRes.status).toBe(200);
    expect(calls[2].url).toBe("https://api.bot.qq.com/v2/groups/GROUP_9/messages");
    expect(calls[2].body.msg_id).toBe("MSG_2");
    expect(calls[2].body.content).toBe("本群 chat_id：group:GROUP_9");
  });

  it("skips passive reply when QQBOT_WEBHOOK_REPLY is 0", async () => {
    mockQQSuccess();
    const res = await dispatch(
      makeWebhookRequest({
        op: 0,
        t: "C2C_MESSAGE_CREATE",
        d: { id: "MSG_3", content: "hi", author: { user_openid: "U3" } },
      }),
      { QQBOT_WEBHOOK_REPLY: "0" },
    );
    expect(res.status).toBe(200);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

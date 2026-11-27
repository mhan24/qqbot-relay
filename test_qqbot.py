import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

os.environ.update(
    QQBOT_APP_ID='test-app-id',
    QQBOT_APP_SECRET='test-app-secret',
    QQBOT_TOKEN='123456:test-bot-token',
)
spec = importlib.util.spec_from_file_location('relay', str(Path(__file__).resolve().with_name('qqbot_server.py')))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class _FakeHTTPResponse:
    def __init__(self, payload, status=200, headers=None):
        self._buf = io.BytesIO(json.dumps(payload).encode('utf-8'))
        self.status = status
        self.headers = headers or {}

    def read(self, *args):
        return self._buf.read(*args)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class RelayTests(unittest.TestCase):
    def setUp(self):
        m._token = None
        m._token_expire = 0.0
        self._send_patcher = patch.object(
            m,
            'send_msg',
            return_value={'id': 'ROBOT1.0_test', 'timestamp': '2026-07-21T10:30:00+08:00'},
        )
        self.send = self._send_patcher.start()
        self.server = m.HTTPServer(('127.0.0.1', 0), m.Handler)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.url = f'http://127.0.0.1:{self.server.server_port}'
        self.endpoint = '/bot123456:test-bot-token/sendMessage'

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join()
        patch.stopall()

    def request(self, path, data=None, headers=None, method=None):
        req = urllib.request.Request(self.url + path, data=data, headers=headers or {}, method=method)
        try:
            response = urllib.request.urlopen(req, timeout=3)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            return response.status, json.loads(response.read())

    def post_json(self, payload, path=None):
        raw = json.dumps(payload).encode('utf-8')
        return self.request(path or self.endpoint, raw, {'Content-Type': 'application/json'})

    def test_health(self):
        status, data = self.request('/healthz')
        self.assertEqual(status, 200)
        self.assertTrue(data['ok'])
        self.send.assert_not_called()

    def test_send_plain_text_c2c(self):
        status, data = self.post_json({
            'chat_id': 'A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4',
            'text': '验证码 123456',
        })
        self.assertEqual(status, 200)
        self.assertTrue(data['ok'])
        self.assertEqual(data['result']['message_id'], 'ROBOT1.0_test')
        self.assertEqual(data['result']['chat'], {'id': 'A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4', 'type': 'private'})
        self.send.assert_called_once_with('private', 'A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4', '验证码 123456', markdown=False)

    def test_send_markdown_and_encoded_token_path(self):
        status, data = self.post_json(
            {
                'chat_id': 'A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4',
                'text': '**短信** 2026-11-27 10086',
                'parse_mode': 'markdown',
            },
            path='/bot123456%3Atest-bot-token/sendMessage',
        )
        self.assertEqual(status, 200)
        self.assertTrue(data['ok'])
        self.send.assert_called_once_with(
            'private',
            'A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4',
            '**短信** 2026-11-27 10086',
            markdown=True,
        )

    def test_send_group_target(self):
        status, data = self.post_json({
            'chat_id': 'group:B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5',
            'text': '群告警',
            'parse_mode': 'MarkdownV2',
        })
        self.assertEqual(status, 200)
        self.assertEqual(data['result']['chat'], {'id': 'B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5', 'type': 'group'})
        self.send.assert_called_once_with('group', 'B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5', '群告警', markdown=True)

    def test_auth_and_legacy_routes_rejected(self):
        status, data = self.post_json({'chat_id': 'A1B2', 'text': 'hi'}, path='/botwrong-token/sendMessage')
        self.assertEqual(status, 401)
        self.assertFalse(data['ok'])
        self.assertEqual(self.request('/qqbot/send?t=123&msg=hi')[0], 404)
        self.assertEqual(self.request(self.endpoint)[0], 405)
        self.assertEqual(self.post_json({'chat_id': 'A1B2', 'text': 'hi'}, path='/bot123456:test-bot-token/getMe')[0], 404)
        self.send.assert_not_called()

    def test_validation_errors(self):
        bad_payloads = [
            {'chat_id': '../evil', 'text': 'hi'},
            {'chat_id': 'channel:123', 'text': 'hi'},
            {'chat_id': True, 'text': 'hi'},
            {'chat_id': 'A1B2', 'text': '   '},
            {'chat_id': 'A1B2', 'text': 'hi', 'parse_mode': 'html'},
            {'chat_id': 'A1B2', 'text': '\ud800'},
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                status, _ = self.post_json(payload)
                self.assertEqual(status, 400)
        self.assertEqual(self.request(self.endpoint, b'{broken', {'Content-Type': 'application/json'})[0], 400)
        self.assertEqual(self.request(self.endpoint, b'x' * 9000, {'Content-Type': 'application/json'})[0], 413)
        self.send.assert_not_called()

    def test_absolute_header_deadline(self):
        with patch.object(m, 'REQUEST_TIMEOUT', 0.2):
            sock = socket.create_connection(self.server.server_address, timeout=2)
            sock.sendall(b'GET /healthz HTTP/1.1\r\nX-Slow: ')
            time.sleep(0.35)
            sock.settimeout(0.3)
            try:
                self.assertEqual(sock.recv(4096), b'')
            finally:
                sock.close()
        self.assertEqual(self.request('/healthz')[0], 200)

    def test_incomplete_authenticated_requests_never_send(self):
        body = b'{"chat_id":"A1B2","text":"do-not-send"}'
        raw_req = (
            f'POST {self.endpoint} HTTP/1.1\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: 100\r\n\r\n'
        ).encode('utf-8') + body
        with patch.object(m, 'REQUEST_TIMEOUT', 0.15):
            sock = socket.create_connection(self.server.server_address, timeout=2)
            sock.sendall(raw_req)
            time.sleep(0.3)
            sock.close()
            time.sleep(0.05)
            self.send.assert_not_called()

    def test_short_body_rejected(self):
        raw_req = (
            f'POST {self.endpoint} HTTP/1.1\r\n'
            'Content-Type: application/json\r\n'
            'Content-Length: 100\r\n\r\n'
            '{"chat_id":"A1B2","text":"do-not-send"}'
        ).encode('utf-8')
        with socket.create_connection(self.server.server_address, timeout=2) as sock:
            sock.sendall(raw_req)
            sock.shutdown(socket.SHUT_WR)
            self.assertIn(b'400', sock.recv(4096))
        self.send.assert_not_called()

    def test_safe_upstream_error_and_log_redaction(self):
        self.send.side_effect = m.UpstreamError('api_error', status=400, err_code=40054013, trace_id='trace-123')
        with patch('builtins.print') as log:
            status, data = self.post_json({'chat_id': 'A1B2', 'text': 'super-secret-sms'})
            logged = str(log.call_args_list)
        self.assertEqual(status, 502)
        self.assertFalse(data['ok'])
        self.assertNotIn('super-secret-sms', str(data))
        self.assertNotIn('123456:test-bot-token', logged)
        self.assertNotIn('super-secret-sms', logged)
        self.assertIn('/bot***/sendMessage', logged)
        self.assertIn('40054013', logged)

    def test_api_v2_token_and_message_protocol(self):
        self._send_patcher.stop()
        calls = []

        def fake_urlopen(req, timeout=15):
            calls.append((req.full_url, json.loads(req.data.decode('utf-8')), dict(req.header_items())))
            if req.full_url.endswith('/app/getAppAccessToken'):
                return _FakeHTTPResponse({'access_token': 'qq-v2-token', 'expires_in': '7200'})
            return _FakeHTTPResponse({'id': 'ROBOT1.0_real', 'timestamp': '2026-11-27T12:00:00+08:00'})

        with patch('urllib.request.urlopen', side_effect=fake_urlopen):
            res = m.send_msg('group', 'GRP_OPENID_1', '# 标题\n正文', markdown=True)
        self.assertEqual(res['id'], 'ROBOT1.0_real')
        self.assertEqual(calls[0][0], 'https://api.bot.qq.com/app/getAppAccessToken')
        self.assertEqual(calls[0][1], {'appId': 'test-app-id', 'clientSecret': 'test-app-secret'})
        self.assertEqual(calls[1][0], 'https://api.bot.qq.com/v2/groups/GRP_OPENID_1/messages')
        self.assertEqual(calls[1][1]['msg_type'], 2)
        self.assertEqual(calls[1][1]['markdown'], {'content': '# 标题\n正文'})
        self.assertNotIn('content', calls[1][1])
        self.assertEqual(calls[1][2].get('Authorization'), 'QQBot qq-v2-token')

    def test_api_v2_token_http_200_business_error(self):
        with patch('urllib.request.urlopen', return_value=_FakeHTTPResponse({'code': 100016, 'message': 'invalid secret'})):
            with self.assertRaises(m.UpstreamError) as ctx:
                m.get_token()
            self.assertEqual(ctx.exception.err_code, 100016)

    def test_api_v2_401_invalidates_cached_token(self):
        self._send_patcher.stop()
        m._token = 'stale-token'
        m._token_expire = time.monotonic() + 3600
        err = urllib.error.HTTPError(
            url='https://api.bot.qq.com/v2/users/U1/messages',
            code=401,
            msg='Unauthorized',
            hdrs={'X-Tps-trace-ID': 'trace-401'},
            fp=io.BytesIO(b'{"err_code":11241,"message":"bad token"}'),
        )
        with patch('urllib.request.urlopen', side_effect=err):
            with self.assertRaises(m.UpstreamError):
                m.send_msg('private', 'U1', 'hello', markdown=False)
        self.assertEqual(m._token_expire, 0.0)


    # ---- Webhook ----
    def post_webhook(self, payload, secret=None, timestamp='1725442341', headers=None):
        raw = json.dumps(payload).encode('utf-8')
        seed = m.webhook_seed(secret)
        sig = m.ed25519_sign(seed, timestamp.encode() + raw).hex()
        h = {'Content-Type': 'application/json', 'X-Signature-Ed25519': sig,
             'X-Signature-Timestamp': timestamp, 'X-Bot-Appid': 'test-app-id'}
        h.update(headers or {})
        return self.request('/qqbot/webhook', raw, h)

    def test_ed25519_rfc8032_vector(self):
        seed = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
        pub = bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
        sig = bytes.fromhex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
                            '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b')
        self.assertEqual(m.ed25519_public_key(seed), pub)
        self.assertEqual(m.ed25519_sign(seed, b''), sig)
        self.assertTrue(m.ed25519_verify(pub, b'', sig))
        self.assertFalse(m.ed25519_verify(pub, b'x', sig))

    def test_qq_official_signature_vectors(self):
        seed = m.webhook_seed('naOC0ocQE3shWLAfffVLB1rhYPG7')
        self.assertEqual(seed, b'naOC0ocQE3shWLAfffVLB1rhYPG7naOC')
        pub = m.ed25519_public_key(seed)
        self.assertEqual(list(pub), [215, 195, 98, 254, 120, 174, 248, 31, 242, 50, 135, 180, 147, 98, 139, 93,
                                     176, 42, 60, 79, 227, 11, 33, 94, 77, 25, 96, 155, 93, 118, 103, 58])
        validation = m.ed25519_sign(m.webhook_seed('DG5g3B4j9X2KOErG'), b'1725442341Arq0D5A61EgUu4OxUvOp').hex()
        self.assertTrue(validation.startswith('87befc99c42c651b3aac0278e71ada33'))

    def test_webhook_validation_op13(self):
        status, data = self.post_webhook({'op': 13, 'd': {'plain_token': 'Arq0D5A61EgUu4OxUvOp', 'event_ts': '1725442341'}})
        self.assertEqual(status, 200)
        self.assertEqual(data['plain_token'], 'Arq0D5A61EgUu4OxUvOp')
        expected = m.ed25519_sign(m.webhook_seed(), b'1725442341Arq0D5A61EgUu4OxUvOp').hex()
        self.assertEqual(data['signature'], expected)
        self.send.assert_not_called()

    def test_webhook_rejects_bad_or_missing_signature(self):
        payload = {'op': 13, 'd': {'plain_token': 'abc', 'event_ts': '1'}}
        status, _ = self.post_webhook(payload, secret='wrong-secret')
        self.assertEqual(status, 401)
        raw = json.dumps(payload).encode()
        status, _ = self.request('/qqbot/webhook', raw, {'Content-Type': 'application/json'})
        self.assertEqual(status, 401)
        status, _ = self.post_webhook(payload, headers={'X-Bot-Appid': 'other'})
        self.assertEqual(status, 401)

    def test_webhook_c2c_event_logs_and_replies_chat_id(self):
        event = {'id': 'evt', 'op': 0, 's': 1, 't': 'C2C_MESSAGE_CREATE',
                 'd': {'id': 'MSG_1', 'content': 'secret-content', 'author': {'user_openid': 'USER_OPENID_9'}}}
        with patch('builtins.print') as log:
            status, data = self.post_webhook(event)
            for _ in range(50):
                if self.send.called:
                    break
                time.sleep(0.02)
            logged = str(log.call_args_list)
        self.assertEqual((status, data), (200, {'op': 12}))
        self.assertIn('USER_OPENID_9', logged)
        self.assertNotIn('secret-content', logged)
        self.send.assert_called_once_with('private', 'USER_OPENID_9', '你的 chat_id：USER_OPENID_9', msg_id='MSG_1')

    def test_webhook_group_at_event(self):
        event = {'op': 0, 't': 'GROUP_AT_MESSAGE_CREATE',
                 'd': {'id': 'MSG_2', 'group_openid': 'GROUP_9', 'author': {'member_openid': 'M1'}}}
        status, data = self.post_webhook(event)
        for _ in range(50):
            if self.send.called:
                break
            time.sleep(0.02)
        self.assertEqual(status, 200)
        self.send.assert_called_once_with('group', 'GROUP_9', '本群 chat_id：group:GROUP_9', msg_id='MSG_2')

    def test_passive_reply_includes_msg_id(self):
        self._send_patcher.stop()
        calls = []

        def fake_urlopen(req, timeout=15):
            calls.append(json.loads(req.data.decode('utf-8')))
            if req.full_url.endswith('/app/getAppAccessToken'):
                return _FakeHTTPResponse({'access_token': 't', 'expires_in': 7200})
            return _FakeHTTPResponse({'id': 'ROBOT1.0_x'})

        with patch('urllib.request.urlopen', side_effect=fake_urlopen):
            m.send_msg('private', 'U1', 'hi', msg_id='MSG_1')
        self.assertEqual(calls[1]['msg_id'], 'MSG_1')
        self.assertEqual(calls[1]['content'], 'hi')


if __name__ == '__main__':
    unittest.main()

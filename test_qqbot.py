import importlib.util
import os
from pathlib import Path
import threading
import unittest
import urllib.request
import urllib.error
import json
from unittest.mock import patch

os.environ.update(QQBOT_APP_ID='test-id', QQBOT_APP_SECRET='test-secret', QQBOT_USER_ID='test-user', QQBOT_ACCESS_KEY='test-access')
spec = importlib.util.spec_from_file_location('relay', str(Path(__file__).resolve().with_name('qqbot_server.py')))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class RelayTests(unittest.TestCase):
    def setUp(self):
        self.send = patch.object(m, 'send_msg', return_value={'id':'test-message'}).start()
        self.server = m.HTTPServer(('127.0.0.1', 0), m.Handler)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.url = 'http://127.0.0.1:%s' % self.server.server_port

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.worker.join()
        patch.stopall()

    def request(self, path, data=None, headers=None):
        req = urllib.request.Request(self.url+path, data=data, headers=headers or {})
        try:
            response = urllib.request.urlopen(req, timeout=3)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            return response.status, json.loads(response.read())

    def test_invalid_unicode_returns_400(self):
        headers = {'Authorization':'Bearer test-access','Content-Type':'application/json'}
        status, data = self.request('/qqbot/send', json.dumps({'msg':'\ud800'}).encode(), headers)
        self.assertEqual(status,400)
        self.send.assert_not_called()

    def test_absolute_header_deadline(self):
        import socket
        import time
        with patch.object(m, 'REQUEST_TIMEOUT', 0.2, create=True):
            sock = socket.create_connection(self.server.server_address, timeout=2)
            sock.sendall(b'GET /healthz HTTP/1.1\r\nX-Slow: ')
            time.sleep(0.35)
            sock.settimeout(0.3)
            try:
                self.assertEqual(sock.recv(4096), b'')
            finally:
                sock.close()
        self.assertEqual(self.request('/healthz')[0],200)

    def test_incomplete_authenticated_requests_never_send(self):
        import socket
        import time
        body = b'{"msg":"do-not-send"}'
        requests = [
            b'GET /qqbot/send?t=test-access&msg=do-not-send HTTP/1.1\r\nX-Slow: ',
            b'POST /qqbot/send HTTP/1.1\r\nAuthorization: Bearer test-access\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n' + body,
        ]
        for request in requests:
            with self.subTest(request=request), patch.object(m, 'REQUEST_TIMEOUT', 0.15):
                sock = socket.create_connection(self.server.server_address, timeout=2)
                sock.sendall(request)
                time.sleep(0.3)
                sock.close()
                time.sleep(0.05)
                self.send.assert_not_called()

    def test_short_body_rejected(self):
        import socket
        request = b'POST /qqbot/send HTTP/1.1\r\nAuthorization: Bearer test-access\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"msg":"do-not-send"}'
        with socket.create_connection(self.server.server_address, timeout=2) as sock:
            sock.sendall(request)
            sock.shutdown(socket.SHUT_WR)
            self.assertIn(b'400', sock.recv(4096))
        self.send.assert_not_called()

    def test_health(self):
        status, data = self.request('/healthz')
        self.assertEqual(status, 200)
        self.assertTrue(data['ok'])
        self.send.assert_not_called()

    def test_post_with_bearer(self):
        status, data = self.request('/qqbot/send', json.dumps({'msg':'测试'}).encode(), {'Authorization':'Bearer test-access','Content-Type':'application/json'})
        self.assertEqual(status, 200)
        self.assertEqual(data['id'], 'test-message')
        self.send.assert_called_once_with('测试')

    def test_legacy_get_compatible(self):
        with patch.object(m, 'ACCESS_KEY', 'test-access'):
            status, data = self.request('/qqbot/send?t=test-access&msg=hello')
            self.assertEqual(status, 200)
            self.send.assert_called_once_with('hello')

    def test_bad_key(self):
        self.assertEqual(self.request('/qqbot/send?t=wrong&msg=hello')[0],403)
        self.send.assert_not_called()

    def test_invalid_json_and_large_body(self):
        headers = {'Authorization':'Bearer test-access','Content-Type':'application/json'}
        self.assertEqual(self.request('/qqbot/send', b'{broken', headers)[0],400)
        self.assertEqual(self.request('/qqbot/send', b'x'*9000, headers)[0],413)
        self.send.assert_not_called()

    def test_empty_message(self):
        headers = {'Authorization':'Bearer test-access','Content-Type':'application/json'}
        self.assertEqual(self.request('/qqbot/send', b'{"msg":"  "}', headers)[0],400)
        self.send.assert_not_called()

    def test_safe_upstream_error(self):
        self.send.side_effect = RuntimeError('secret-upstream-value')
        with patch.object(m, 'ACCESS_KEY', 'test-access'):
            status, data = self.request('/qqbot/send?t=test-access&msg=hello')
        self.assertEqual(status,502)
        self.assertNotIn('secret-upstream-value',str(data))

    def test_log_does_not_leak_query(self):
        with patch('builtins.print') as log:
            self.request('/qqbot/send?t=secret-key&msg=secret-message')
            text = str(log.call_args_list)
            self.assertNotIn('secret-key',text)
            self.assertNotIn('secret-message',text)

if __name__ == '__main__': unittest.main()

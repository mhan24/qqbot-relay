#!/usr/bin/env python3
"""QQ 推送中转：兼容旧 GET，推荐带 Bearer 鉴权的 JSON POST。"""
import collections
import hmac
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_ID = os.environ.get('QQBOT_APP_ID', '')
APP_SECRET = os.environ.get('QQBOT_APP_SECRET', '')
USER_ID = os.environ.get('QQBOT_USER_ID', '')
ACCESS_KEY = os.environ.get('QQBOT_ACCESS_KEY', '')
VERSION = '2.0'
MAX_BODY = 8192
MAX_MESSAGE = 2000
REQUEST_TIMEOUT = 12
_token = None
_token_expire = 0
_token_lock = threading.Lock()


def get_token():
    global _token, _token_expire
    with _token_lock:
        now = time.monotonic()
        if _token and _token_expire > now + 60:
            return _token
        body = json.dumps({'appId': APP_ID, 'clientSecret': APP_SECRET}).encode()
        req = urllib.request.Request('https://bots.qq.com/app/getAppAccessToken',
            data=body, headers={'Content-Type': 'application/json'}, method='POST')
        with urllib.request.urlopen(req, timeout=15) as response:
            data = json.load(response)
        token = data.get('access_token')
        if not isinstance(token, str) or not token:
            raise ValueError('invalid token response')
        expiry = int(data.get('expires_in', 7200))
        _token, _token_expire = token, now + max(0, expiry)
        return token


def send_msg(content):
    token = get_token()
    body = json.dumps({'content': content, 'msg_type': 0,
        'msg_seq': time.time_ns() % 2147483647}, ensure_ascii=False).encode()
    req = urllib.request.Request(f'https://api.sgroup.qq.com/v2/users/{USER_ID}/messages',
        data=body, method='POST', headers={'Content-Type': 'application/json',
        'Authorization': 'QQBot ' + token})
    # 不自动重试发送，避免超时后重复推送。
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            result = json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            global _token_expire
            with _token_lock:
                if _token == token:
                    _token_expire = 0
        raise
    if not isinstance(result, dict) or not result.get('id'):
        raise ValueError('invalid message response')
    return result


class HTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, *args, **kwargs):
        self._slots = threading.BoundedSemaphore(16)
        self._rate_lock = threading.Lock()
        self._sends = collections.deque()
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(b'HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def allow_send(self):
        with self._rate_lock:
            now = time.monotonic()
            while self._sends and self._sends[0] <= now - 60:
                self._sends.popleft()
            if len(self._sends) >= 60:
                return False
            self._sends.append(now)
            return True

    def handle_error(self, request, client_address):
        # 避免异常堆栈意外输出密钥或消息正文。
        print(json.dumps({'event':'handler_error'}, ensure_ascii=False), flush=True)


class Handler(BaseHTTPRequestHandler):
    server_version = 'QQRelay/' + VERSION
    sys_version = ''

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def handle_one_request(self):
        # 总读取时限，而非可被逐字节发送绕过的单次 socket 超时。
        self._read_lock = threading.Lock()
        self._read_expired = False
        self._input_committed = False
        self._read_deadline = time.monotonic() + REQUEST_TIMEOUT
        self._read_timer = threading.Timer(REQUEST_TIMEOUT, self._abort_read)
        self._read_timer.daemon = True
        self._read_timer.start()
        try:
            super().handle_one_request()
        finally:
            self._read_timer.cancel()

    def _abort_read(self):
        with self._read_lock:
            if self._input_committed:
                return
            self._read_expired = True
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def parse_request(self):
        # stdlib 的头解析会接受 EOF，显式要求结束请求头的空行。
        original = self.rfile
        class HeaderReader:
            complete = False
            def readline(reader, size=-1):
                line = original.readline(size)
                if line in (b'\r\n', b'\n'):
                    reader.complete = True
                return line
        reader = HeaderReader()
        self.rfile = reader
        try:
            valid = super().parse_request()
        finally:
            self.rfile = original
        if not reader.complete or self._read_expired:
            self.close_connection = True
            return False
        return valid

    def _commit_input(self):
        # 与截止回调互斥：请求超时后绝不执行发送副作用。
        with self._read_lock:
            if self._read_expired or time.monotonic() >= self._read_deadline:
                self.close_connection = True
                return False
            self._input_committed = True
            self._read_timer.cancel()
            return True

    def do_GET(self):
        if len(self.path) > 12288:
            self._resp(414, {'error': 'URI too long'})
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path in ('/', '/healthz'):
            self._resp(200, {'ok': True, 'service': 'qqbot', 'version': VERSION})
            return
        if parsed.path != '/qqbot/send':
            self._resp(404, {'error': 'not found'})
            return
        try:
            query = urllib.parse.parse_qs(parsed.query, max_num_fields=10)
        except ValueError:
            self._resp(400, {'error': 'invalid query'})
            return
        if not self._auth(query.get('t', [''])[0]):
            return
        self._send(query.get('msg', [''])[0])

    def do_POST(self):
        if urllib.parse.urlsplit(self.path).path != '/qqbot/send':
            self._resp(404, {'error': 'not found'})
            return
        if not self._auth():
            return
        if self.headers.get('Transfer-Encoding'):
            self._resp(400, {'error':'transfer encoding not supported'})
            return
        if self.headers.get_content_type() != 'application/json':
            self._resp(415, {'error': 'application/json required'})
            return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if size < 1:
                raise ValueError()
        except ValueError:
            self._resp(400, {'error': 'invalid content length'})
            return
        if size > MAX_BODY:
            self._resp(413, {'error': 'body too large'})
            return
        try:
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError('incomplete body')
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError()
        except (ValueError, OSError):
            self._resp(400, {'error': 'invalid JSON'})
            return
        self._send(data.get('msg'))

    def _auth(self, legacy_key=''):
        auth = self.headers.get('Authorization', '')
        key = auth[7:] if auth.startswith('Bearer ') else legacy_key
        if not ACCESS_KEY or not hmac.compare_digest(key.encode(), ACCESS_KEY.encode()):
            self._resp(403, {'error': 'bad key'})
            return False
        return True

    def _send(self, msg):
        if not isinstance(msg, str) or not msg.strip():
            self._resp(400, {'error': 'msg required'})
            return
        try:
            encoded_size = len(msg.encode('utf-8'))
        except UnicodeEncodeError:
            self._resp(400, {'error': 'invalid message encoding'})
            return
        if len(msg) > MAX_MESSAGE or encoded_size > 8000:
            self._resp(413, {'error': 'message too large'})
            return
        if not self._commit_input():
            return
        if not self.server.allow_send():
            self._resp(429, {'error': 'rate limit exceeded'})
            return
        try:
            result = send_msg(msg)
            self._resp(200, {'ok': True, 'id': result['id']})
        except Exception as exc:
            print(json.dumps({'event': 'upstream_error', 'type': type(exc).__name__}), flush=True)
            self._resp(502, {'ok': False, 'error': 'QQ upstream request failed'})

    def _resp(self, code, obj):
        self._read_timer.cancel()
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Connection', 'close')
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def log_request(self, code='-', size='-'):
        # 不记录原始 URL、query、Authorization 或消息正文。
        path = urllib.parse.urlsplit(self.path).path
        route = path if path in ('/', '/healthz', '/qqbot/send') else 'other'
        print(json.dumps({'event':'request', 'method':self.command,
            'route':route, 'status':code}), flush=True)

    def log_message(self, fmt, *args):
        # HTTP 解析错误也不输出用户可控的原始请求行。
        print(json.dumps({'event':'http_error'}), flush=True)


if __name__ == '__main__':
    if not all((APP_ID, APP_SECRET, USER_ID, ACCESS_KEY)):
        raise SystemExit('Missing required QQBOT environment settings')
    port = int(os.environ.get('QQBOT_PORT', '8100'))
    print(json.dumps({'event':'started', 'port':port, 'version':VERSION}), flush=True)
    HTTPServer(('127.0.0.1', port), Handler).serve_forever()

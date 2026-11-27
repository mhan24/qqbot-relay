#!/usr/bin/env python3
"""QQ Bot API v2 推送中转：兼容 Telegram Bot sendMessage 风格接口。"""
import collections
import hmac
import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_BASE = 'https://api.bot.qq.com'
APP_ID = os.environ.get('QQBOT_APP_ID', '')
APP_SECRET = os.environ.get('QQBOT_APP_SECRET', '')
BOT_TOKEN = os.environ.get('QQBOT_TOKEN', '')
VERSION = '3.0'
MAX_BODY = 8192
MAX_MESSAGE = 2000
REQUEST_TIMEOUT = 12
OPENID_RE = re.compile(r'^[A-Za-z0-9_-]{1,128}$')

_token = None
_token_expire = 0.0
_token_lock = threading.Lock()
_seq_lock = threading.Lock()
_seq = int(time.time() * 1000) % 1_000_000_000


class UpstreamError(RuntimeError):
    def __init__(self, reason, status=None, err_code=None, trace_id=None):
        super().__init__(reason)
        self.status = status if isinstance(status, int) else None
        self.err_code = err_code if isinstance(err_code, int) else None
        self.trace_id = trace_id if isinstance(trace_id, str) and len(trace_id) <= 128 else None


def _next_msg_seq():
    global _seq
    with _seq_lock:
        _seq = (_seq % 2147483646) + 1
        return _seq


def _invalidate_token(bad_token):
    global _token_expire
    with _token_lock:
        if _token == bad_token:
            _token_expire = 0.0


def get_token():
    global _token, _token_expire
    with _token_lock:
        now = time.monotonic()
        if _token and _token_expire > now + 60:
            return _token
        body = json.dumps({'appId': APP_ID, 'clientSecret': APP_SECRET}).encode('utf-8')
        req = urllib.request.Request(
            f'{API_BASE}/app/getAppAccessToken',
            data=body,
            headers={'Content-Type': 'application/json; charset=utf-8'},
            method='POST',
        )
        with urllib.request.urlopen(req, timeout=15) as response:
            data = json.load(response)
        if not isinstance(data, dict):
            raise UpstreamError('invalid_token_response')
        # getAppAccessToken 业务失败时 HTTP 状态码仍为 200，需优先检查 code。
        if data.get('code') not in (None, 0):
            raise UpstreamError('token_error', err_code=data.get('code'))
        token = data.get('access_token')
        if not isinstance(token, str) or not token:
            raise UpstreamError('missing_access_token')
        expiry = int(data.get('expires_in', 7200))
        _token, _token_expire = token, now + max(0, expiry)
        return token


def parse_target(chat_id):
    if isinstance(chat_id, bool) or not isinstance(chat_id, (str, int)):
        raise ValueError('invalid chat_id')
    raw = str(chat_id).strip()
    prefix, sep, openid = raw.partition(':')
    if sep:
        kind = prefix.lower()
        if kind not in ('user', 'c2c', 'group'):
            raise ValueError('invalid chat_id prefix')
        chat_type = 'group' if kind == 'group' else 'private'
    else:
        openid = raw
        chat_type = 'private'
    if not OPENID_RE.fullmatch(openid):
        raise ValueError('invalid openid')
    return chat_type, openid


def parse_mode_flag(parse_mode):
    if parse_mode is None:
        return False
    if not isinstance(parse_mode, str):
        raise ValueError('invalid parse_mode')
    mode = parse_mode.strip().lower()
    if not mode:
        return False
    if mode in ('markdown', 'markdownv2'):
        return True
    raise ValueError('unsupported parse_mode')


def send_msg(chat_type, openid, text, markdown=False):
    token = get_token()
    route = 'groups' if chat_type == 'group' else 'users'
    payload = {'msg_seq': _next_msg_seq()}
    if markdown:
        payload['msg_type'] = 2
        payload['markdown'] = {'content': text}
    else:
        payload['msg_type'] = 0
        payload['content'] = text
    body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
    req = urllib.request.Request(
        f'{API_BASE}/v2/{route}/{openid}/messages',
        data=body,
        method='POST',
        headers={
            'Content-Type': 'application/json; charset=utf-8',
            'Authorization': 'QQBot ' + token,
        },
    )
    # 不自动重试发送，避免超时后重复推送。
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            status = getattr(response, 'status', 200)
            headers = getattr(response, 'headers', None)
            trace_id = headers.get('X-Tps-trace-ID') if headers else None
            result = json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            _invalidate_token(token)
        err_code = None
        trace_id = exc.headers.get('X-Tps-trace-ID') if exc.headers else None
        try:
            err_data = json.loads(exc.read(4096))
            if isinstance(err_data, dict):
                err_code = err_data.get('err_code', err_data.get('code'))
                trace_id = err_data.get('trace_id') or trace_id
        except Exception:
            pass
        raise UpstreamError('http_error', status=exc.code, err_code=err_code, trace_id=trace_id) from None

    if not isinstance(result, dict):
        raise UpstreamError('invalid_json', status=status, trace_id=trace_id)
    err_code = result.get('err_code', result.get('code'))
    trace_id = result.get('trace_id') or trace_id
    if err_code in (11241, 11242):
        _invalidate_token(token)
    if status != 200 or err_code not in (None, 0) or not isinstance(result.get('id'), str) or not result['id']:
        raise UpstreamError('api_error', status=status, err_code=err_code, trace_id=trace_id)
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
        print(json.dumps({'event': 'handler_error'}, ensure_ascii=False), flush=True)


def _parse_bot_route(path):
    clean = urllib.parse.urlsplit(path).path
    if not clean.startswith('/bot'):
        return None, None
    token_part, sep, method = clean[4:].partition('/')
    if not sep or '/' in method or not method:
        return urllib.parse.unquote(token_part), None
    return urllib.parse.unquote(token_part), method


def _safe_route(path):
    clean = urllib.parse.urlsplit(path).path
    if clean in ('/', '/healthz'):
        return clean
    if clean.startswith('/bot'):
        _, method = _parse_bot_route(path)
        return '/bot***/sendMessage' if method == 'sendMessage' else '/bot***'
    return 'other'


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
        if len(self.path) > 2048:
            self._err(414, 'URI Too Long')
            return
        clean = urllib.parse.urlsplit(self.path).path
        if clean in ('/', '/healthz'):
            self._resp(200, {'ok': True, 'service': 'qqbot', 'version': VERSION})
            return
        if clean.startswith('/bot'):
            self._err(405, 'Method Not Allowed')
            return
        self._err(404, 'Not Found')

    def do_POST(self):
        if len(self.path) > 2048:
            self._err(414, 'URI Too Long')
            return
        req_token, method = _parse_bot_route(self.path)
        if req_token is None:
            self._err(404, 'Not Found')
            return
        if not BOT_TOKEN or not hmac.compare_digest(req_token.encode('utf-8'), BOT_TOKEN.encode('utf-8')):
            self._err(401, 'Unauthorized')
            return
        if method != 'sendMessage':
            self._err(404, 'Not Found')
            return
        if self.headers.get('Transfer-Encoding'):
            self._err(400, 'Bad Request: transfer encoding not supported')
            return
        if self.headers.get_content_type() != 'application/json':
            self._err(415, 'Unsupported Media Type: application/json required')
            return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if size < 1:
                raise ValueError()
        except ValueError:
            self._err(400, 'Bad Request: invalid content length')
            return
        if size > MAX_BODY:
            self._err(413, 'Payload Too Large: body too large')
            return
        try:
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError('incomplete body')
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError('json object required')
        except (ValueError, OSError):
            self._err(400, 'Bad Request: invalid JSON')
            return
        self._handle_send(data)

    def _handle_send(self, data):
        try:
            chat_type, openid = parse_target(data.get('chat_id'))
        except ValueError:
            self._err(400, 'Bad Request: invalid chat_id')
            return
        try:
            markdown = parse_mode_flag(data.get('parse_mode'))
        except ValueError:
            self._err(400, 'Bad Request: unsupported parse_mode')
            return
        text = data.get('text')
        if not isinstance(text, str) or not text.strip():
            self._err(400, 'Bad Request: message text is empty')
            return
        try:
            encoded_size = len(text.encode('utf-8'))
        except UnicodeEncodeError:
            self._err(400, 'Bad Request: invalid message encoding')
            return
        if len(text) > MAX_MESSAGE or encoded_size > 8000:
            self._err(413, 'Payload Too Large: message too large')
            return
        if not self._commit_input():
            return
        if not self.server.allow_send():
            self._err(429, 'Too Many Requests: rate limit exceeded')
            return
        try:
            upstream = send_msg(chat_type, openid, text, markdown=markdown)
        except Exception as exc:
            log_entry = {'event': 'upstream_error', 'type': type(exc).__name__}
            if isinstance(exc, UpstreamError):
                if exc.status is not None:
                    log_entry['upstream_status'] = exc.status
                if exc.err_code is not None:
                    log_entry['err_code'] = exc.err_code
                if exc.trace_id is not None:
                    log_entry['trace_id'] = exc.trace_id
            print(json.dumps(log_entry, ensure_ascii=False), flush=True)
            self._err(502, 'Bad Gateway: QQ upstream request failed')
            return

        msg_id = upstream['id']
        res = {
            'message_id': msg_id,
            'id': msg_id,
            'chat': {'id': openid, 'type': chat_type},
        }
        if isinstance(upstream.get('timestamp'), str):
            res['timestamp'] = upstream['timestamp']
        self._resp(200, {'ok': True, 'result': res})

    def _err(self, code, description):
        self._resp(code, {'ok': False, 'error_code': code, 'description': description})

    def _resp(self, code, obj):
        self._read_timer.cancel()
        body = json.dumps(obj, ensure_ascii=False).encode('utf-8')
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
        # 绝不记录路径中的 bot token、查询参数或消息正文。
        print(json.dumps({
            'event': 'request',
            'method': self.command,
            'route': _safe_route(self.path),
            'status': code,
        }), flush=True)

    def log_message(self, fmt, *args):
        # HTTP 解析错误也不输出用户可控的原始请求行。
        print(json.dumps({'event': 'http_error'}), flush=True)


if __name__ == '__main__':
    if not all((APP_ID, APP_SECRET, BOT_TOKEN)):
        raise SystemExit('Missing required QQBOT environment settings (QQBOT_APP_ID, QQBOT_APP_SECRET, QQBOT_TOKEN)')
    bind = os.environ.get('QQBOT_BIND', '127.0.0.1')
    port = int(os.environ.get('QQBOT_PORT', '8100'))
    print(json.dumps({'event': 'started', 'bind': bind, 'port': port, 'version': VERSION}), flush=True)
    HTTPServer((bind, port), Handler).serve_forever()

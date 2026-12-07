"""验证临时会话、签名和请求时间，去重后接收文件。"""

import base64
import hashlib
import json
import sqlite3
import sys
from collections.abc import Callable
from functools import partial
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa

from ..core.trust import SessionTrust, TrustedSession
from ..core.crypto import MAX_FILE_SIZE, FileSizeError, decrypt_file, key_fingerprint, verify_payload
from ..core.history import RequestConflict, TransferHistory
from ..core.protocol import (
    CLOSE_PATH,
    MAX_REQUEST_SIZE,
    SESSION_HEADER,
    SIGNATURE_HEADER,
    TRANSFER_PATH,
    TransferRequest,
    parse_request,
)
from ..core.storage import save_transfer


class Receiver(BaseHTTPRequestHandler):
    timeout = 10  # 套接字读取超时，单位为秒

    def __init__(self, *args, private_key, receiver_id, trust, history, output_dir, on_saved, max_file_size):
        self.private_key = private_key
        self.receiver_id = receiver_id
        self.trust = trust
        self.history = history
        self.output_dir = output_dir
        self.on_saved = on_saved
        self.max_file_size = max_file_size
        super().__init__(*args)

    def log_message(self, format: str, *args) -> None:
        # Windows --windowed 或桌面应用无控制台时 sys.stderr 为 None，
        # BaseHTTPRequestHandler.send_response 会先写日志再发响应，必须做空值保护。
        if sys.stderr is not None:
            super().log_message(format, *args)

    def respond(self, status: int, **result) -> None:
        body = json.dumps(result, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def do_POST(self) -> None:
        if self.path not in {TRANSFER_PATH, CLOSE_PATH}:
            self.respond(404, error="接口不存在")
            return
        if self.headers.get_content_type() != "application/json":
            self.respond(415, error="请求必须使用 application/json")
            return
        try:
            length = int(self.headers["Content-Length"])
            if length <= 0:
                raise ValueError
        except (TypeError, ValueError):
            self.respond(400, error="无效的请求长度")
            return
        if length > MAX_REQUEST_SIZE:
            self.respond(413, error="请求超过 15 MiB")
            return
        signatures = self.headers.get_all(SIGNATURE_HEADER, [])
        sessions = self.headers.get_all(SESSION_HEADER, [])
        if len(signatures) != 1 or len(sessions) != 1:
            self.respond(403, error="必须提供一份签名和一个配对会话")
            return
        payload = self.rfile.read(length)
        if len(payload) != length:
            self.respond(400, error="请求未接收完整")
            return

        session_id = sessions[0]
        session = self.trust.lookup(session_id)
        if session is None:
            self.respond(403, error="会话未配对、已关闭或已过期")
            return
        try:
            signature = base64.b64decode(signatures[0], validate=True)
            verify_payload(payload, signature, session.public_key)
        except (InvalidSignature, ValueError):
            self.respond(403, error="发送方签名无效")
            return

        try:
            request = parse_request(payload)
        except (ValueError, RecursionError) as exc:
            self.respond(400, error=str(exc) if isinstance(exc, ValueError) else "请求格式无效")
            return
        expected = "send" if self.path == TRANSFER_PATH else "close"
        if request.session_id != session_id or request.action != expected:
            self.respond(403, error="签名中的会话或操作与请求不匹配")
            return
        if request.action == "close":
            self.trust.forget(session_id)
            self.respond(200, closed=True)
            return
        self._receive_file(request, payload, session)

    def _receive_file(self, request: TransferRequest, payload: bytes, session: TrustedSession) -> None:
        try:
            claim = self.history.claim(
                request.session_id, request.request_id, request.sent_at,
                hashlib.sha256(payload).hexdigest(),
            )
        except RequestConflict as exc:
            self.respond(409, error=str(exc))
            return
        except sqlite3.Error:
            self.respond(503, error="请求记录不可用")
            return

        # 原样重试只返回之前的回执，既不再保存也不延长会话。
        if not claim.is_new:
            if claim.is_saved:
                self.respond(200, transfer_id=claim.transfer_id)
            else:
                self.respond(409, error="请求已登记但没有成功回执")
            return
        try:
            filename, data = decrypt_file(
                request.envelope.encode("ascii"), self.private_key, max_file_size=self.max_file_size,
            )
        except FileSizeError as exc:
            self.respond(413, error=str(exc))
            return
        except (ValueError, TypeError, RecursionError, InvalidTag):
            self.respond(400, error="加密包无效或校验失败")
            return

        try:
            save_transfer(self.output_dir, claim.transfer_id, filename, data)
            self.history.mark_saved(
                request.session_id, request.request_id, self.receiver_id,
                session.sender_id, self.client_address[0],
            )
        except (OSError, sqlite3.Error):
            self.log_error("传输 %s 的文件或回执保存失败", claim.transfer_id)
            self.respond(500, error="文件或回执保存失败")
            return
        self.trust.renew(request.session_id)
        if self.on_saved is not None:
            self.on_saved(claim.transfer_id, filename)
        self.respond(201, transfer_id=claim.transfer_id)


class _TransferServer(HTTPServer):
    def __init__(self, address, handler, trust: SessionTrust) -> None:
        self.trust = trust
        super().__init__(address, handler)

    def service_actions(self) -> None:
        self.trust.expire()


def create_server(
    host: str, port: int, *, private_key: rsa.RSAPrivateKey,
    trust: SessionTrust, history: TransferHistory, output_dir: Path,
    on_saved: Callable[[str, str], None] | None = None,
    max_file_size: int = MAX_FILE_SIZE,
) -> HTTPServer:
    """让配对和收件共享同一个内存信任列表。"""
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    handler = partial(
        Receiver, private_key=private_key, receiver_id=key_fingerprint(private_key.public_key()),
        trust=trust, history=history, output_dir=output_dir, on_saved=on_saved, max_file_size=max_file_size,
    )
    return _TransferServer((host, port), handler, trust)

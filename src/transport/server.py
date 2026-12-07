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
from ..core.crypto import MAX_FILE_SIZE, TAG_SIZE, FileSizeError, decrypt_file, key_fingerprint, verify_payload
from ..core.history import RequestConflict, TransferHistory
from ..core.protocol import (
    CLOSE_PATH,
    MAX_REQUEST_SIZE,
    SESSION_HEADER,
    SIGNATURE_HEADER,
    STREAM_TRANSFER_PATH,
    TRANSFER_PATH,
    TransferRequest,
    parse_request,
)
from ..core.storage import open_transfer_writer, save_transfer
from ..core.stream import (
    FRAME_LENGTH_SIZE,
    MAX_HEADER_BYTES,
    chunk_count,
    expected_chunk_plain_size,
    expected_wire_length,
    open_stream_receiver,
    parse_stream_header,
    read_exact,
)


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
        if self.path == STREAM_TRANSFER_PATH:
            self._handle_stream_post()
            return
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

    def _handle_stream_post(self) -> None:
        """处理分块流式 AEAD 传输：先验头部签名与上限，再逐块解密写入临时文件并原子落盘。"""
        if self.headers.get_content_type() != "application/octet-stream":
            self.respond(415, error="流式传输必须使用 application/octet-stream")
            return
        try:
            content_length = int(self.headers["Content-Length"])
            if content_length <= FRAME_LENGTH_SIZE:
                raise ValueError
        except (TypeError, ValueError):
            self.respond(400, error="无效的流式请求长度")
            return
        signatures = self.headers.get_all(SIGNATURE_HEADER, [])
        sessions = self.headers.get_all(SESSION_HEADER, [])
        if len(signatures) != 1 or len(sessions) != 1:
            self.respond(403, error="必须提供一份签名和一个配对会话")
            return

        session_id = sessions[0]
        session = self.trust.lookup(session_id)
        if session is None:
            self.respond(403, error="会话未配对、已关闭或已过期")
            return

        # 1. 先只读元数据头帧，验完 RSA-PSS 签名与上限后再决定是否读取后续数据块。
        try:
            header_len = int.from_bytes(read_exact(self.rfile, FRAME_LENGTH_SIZE), "big")
            if not 1 <= header_len <= MAX_HEADER_BYTES or FRAME_LENGTH_SIZE + header_len > content_length:
                self.respond(400, error="流式请求头长度无效")
                return
            header_bytes = read_exact(self.rfile, header_len)
        except EOFError:
            self.respond(400, error="流式请求头未接收完整")
            return

        try:
            signature = base64.b64decode(signatures[0], validate=True)
            verify_payload(header_bytes, signature, session.public_key)
        except (InvalidSignature, ValueError):
            self.respond(403, error="发送方签名无效")
            return

        try:
            header = parse_stream_header(header_bytes)
        except (ValueError, RecursionError) as exc:
            self.respond(400, error=str(exc) if isinstance(exc, ValueError) else "流式请求头格式无效")
            return
        if header.session_id != session_id:
            self.respond(403, error="签名中的会话与请求不匹配")
            return
        if header.file_size > self.max_file_size:
            self.respond(413, error="文件超过接收端大小限制")
            return
        if content_length != expected_wire_length(header_len, header.file_size, header.chunk_size):
            self.respond(400, error="流式请求总长度与文件元信息不匹配")
            return

        # 2. SQLite 幂等抢占：同请求重试直接返回原编号，换包冲突返回 409。
        try:
            claim = self.history.claim(
                header.session_id, header.request_id, header.sent_at,
                hashlib.sha256(header_bytes).hexdigest(),
            )
        except RequestConflict as exc:
            self.respond(409, error=str(exc))
            return
        except sqlite3.Error:
            self.respond(503, error="请求记录不可用")
            return

        if not claim.is_new:
            if claim.is_saved:
                self.respond(200, transfer_id=claim.transfer_id)
            else:
                self.respond(409, error="请求已登记但没有成功回执")
            return

        # 3. RSA-OAEP 解封主密钥并解密原文件名。
        try:
            filename, ctx = open_stream_receiver(header, self.private_key)
        except (ValueError, TypeError, InvalidTag):
            self.respond(400, error="流式加密头无效或密钥解封失败")
            return

        # 4. 恒定内存逐块读取、AEAD 验签解密并写入临时文件；全部通过且总字节一致后原子落盘。
        total_chunks = chunk_count(header.file_size, header.chunk_size)
        written = 0
        try:
            with open_transfer_writer(self.output_dir, claim.transfer_id, filename) as writer:
                for index in range(total_chunks):
                    is_final = index == total_chunks - 1
                    expected_plain = expected_chunk_plain_size(header.file_size, header.chunk_size, index)
                    frame_len = int.from_bytes(read_exact(self.rfile, FRAME_LENGTH_SIZE), "big")
                    if frame_len != expected_plain + TAG_SIZE:
                        raise ValueError("数据块长度与预期不符")
                    ciphertext = read_exact(self.rfile, frame_len)
                    plaintext = ctx.decrypt_chunk(index, ciphertext, is_final=is_final)
                    if len(plaintext) != expected_plain:
                        raise ValueError("解密后的分块长度异常")
                    if plaintext:
                        writer.write(plaintext)
                        written += len(plaintext)
                if written != header.file_size:
                    raise ValueError("接收到的文件总字节数不完整")
        except (EOFError, ValueError, InvalidTag):
            self.respond(400, error="流式数据块校验失败、顺序异常或提前截断")
            return
        except OSError:
            self.log_error("流式传输 %s 的文件保存失败", claim.transfer_id)
            self.respond(500, error="文件保存失败")
            return

        try:
            self.history.mark_saved(
                header.session_id, header.request_id, self.receiver_id,
                session.sender_id, self.client_address[0],
            )
        except sqlite3.Error:
            self.log_error("流式传输 %s 的回执记录失败", claim.transfer_id)
            self.respond(500, error="回执保存失败")
            return

        self.trust.renew(header.session_id)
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

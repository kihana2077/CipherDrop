"""分块流式 AEAD 加密协议（v5）：HKDF 派生块密钥与唯一 Nonce，AAD 绑定块序号与结束标记。"""

from __future__ import annotations

import base64
import json
import os
import re
import time
from dataclasses import dataclass
from typing import BinaryIO
from uuid import uuid4

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .crypto import (
    KEY_SIZE,
    MAX_FILENAME_BYTES,
    NONCE_SIZE,
    TAG_SIZE,
    FileCipher,
    _CIPHER_PROFILES,
    _create_cipher,
    _oaep,
    _validate_filename,
)
from .protocol import FUTURE_CLOCK_SKEW, MAX_REQUEST_AGE


STREAM_VERSION = 5
STREAM_ACTION = "send_stream"
STREAM_INFO = b"cipherdrop/stream/v5"
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 单块 1 MiB，平衡内存占用与网络吞吐
MIN_CHUNK_SIZE = 4 * 1024
MAX_CHUNK_SIZE = 4 * 1024 * 1024
DEFAULT_STREAM_MAX_FILE_SIZE = 100 * 1024 * 1024  # 默认单文件接收上限 100 MiB
MAX_STREAM_FILE_SIZE = 1024 * 1024 * 1024  # 可配置上限 1 GiB
STREAM_SALT_SIZE = 16
FRAME_LENGTH_SIZE = 4
MAX_HEADER_BYTES = 16 * 1024
_ID = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class StreamHeader:
    session_id: str
    request_id: str
    sent_at: int
    cipher: FileCipher
    chunk_size: int
    file_size: int
    salt: bytes
    encrypted_key: bytes
    encrypted_filename: bytes


def derive_stream_material(master_key: bytes, salt: bytes) -> tuple[bytes, bytes, bytes]:
    """用 HKDF-SHA256 派生 32B 文件密钥、12B 数据块基础 Nonce 与 12B 文件名专用 Nonce。"""
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE + NONCE_SIZE * 2,
        salt=salt,
        info=STREAM_INFO,
    ).derive(master_key)
    file_key = derived[:KEY_SIZE]
    nonce_base = derived[KEY_SIZE : KEY_SIZE + NONCE_SIZE]
    filename_nonce = derived[KEY_SIZE + NONCE_SIZE :]
    return file_key, nonce_base, filename_nonce


def chunk_nonce(nonce_base: bytes, index: int) -> bytes:
    """将基础 Nonce 后 8 字节与块号异或，保证同一密钥下每块 Nonce 严格唯一。"""
    if index < 0 or index >= (1 << 64):
        raise ValueError("分块序号超出允许范围")
    tail = int.from_bytes(nonce_base[4:], "big") ^ index
    return nonce_base[:4] + tail.to_bytes(8, "big")


def filename_aad(request_id: str, cipher: FileCipher) -> bytes:
    return f"cipherdrop/stream/v5|name|{request_id}|{cipher.value}".encode("ascii")


def chunk_aad(request_id: str, cipher: FileCipher, index: int, is_final: bool) -> bytes:
    """将请求号、算法标识、块序号与结束标记绑入 AAD，抵御乱序、串包与尾部截断攻击。"""
    return f"cipherdrop/stream/v5|chunk|{request_id}|{cipher.value}|{index}|{int(is_final)}".encode("ascii")


def chunk_count(file_size: int, chunk_size: int) -> int:
    """0 字节空文件也发送 1 个带 is_final=1 的空数据块，以便与网络中断区分。"""
    if file_size == 0:
        return 1
    return (file_size + chunk_size - 1) // chunk_size


def expected_chunk_plain_size(file_size: int, chunk_size: int, index: int) -> int:
    total = chunk_count(file_size, chunk_size)
    if file_size == 0:
        return 0
    if index < total - 1:
        return chunk_size
    return file_size - index * chunk_size


def expected_wire_length(header_len: int, file_size: int, chunk_size: int) -> int:
    """预先计算整个流式 HTTP 请求体的精确字节数（无填充、无 Base64 膨胀）。"""
    total_chunks = chunk_count(file_size, chunk_size)
    return FRAME_LENGTH_SIZE + header_len + file_size + total_chunks * (FRAME_LENGTH_SIZE + TAG_SIZE)


class StreamCipherContext:
    """封装单次流式传输的对称 AEAD 实例与分块加解密接口。"""

    def __init__(
        self,
        *,
        cipher: FileCipher,
        request_id: str,
        file_key: bytes,
        nonce_base: bytes,
        filename_nonce: bytes,
    ) -> None:
        self.cipher = cipher
        self.request_id = request_id
        self._nonce_base = nonce_base
        self._filename_nonce = filename_nonce
        _, cipher_type, _ = _CIPHER_PROFILES[cipher]
        self._aead = _create_cipher(cipher_type, file_key)

    def encrypt_filename(self, filename: str) -> bytes:
        _validate_filename(filename)
        encoded = filename.encode("utf-8")
        if len(encoded) > MAX_FILENAME_BYTES:
            raise ValueError("文件名的 UTF-8 编码超过 255 字节")
        return self._aead.encrypt(self._filename_nonce, encoded, filename_aad(self.request_id, self.cipher))

    def decrypt_filename(self, encrypted_filename: bytes) -> str:
        raw = self._aead.decrypt(self._filename_nonce, encrypted_filename, filename_aad(self.request_id, self.cipher))
        if not 1 <= len(raw) <= MAX_FILENAME_BYTES:
            raise ValueError("加密流中的文件名长度无效")
        filename = raw.decode("utf-8")
        _validate_filename(filename)
        return filename

    def encrypt_chunk(self, index: int, plaintext: bytes, *, is_final: bool) -> bytes:
        return self._aead.encrypt(
            chunk_nonce(self._nonce_base, index),
            plaintext,
            chunk_aad(self.request_id, self.cipher, index, is_final),
        )

    def decrypt_chunk(self, index: int, ciphertext: bytes, *, is_final: bool) -> bytes:
        return self._aead.decrypt(
            chunk_nonce(self._nonce_base, index),
            ciphertext,
            chunk_aad(self.request_id, self.cipher, index, is_final),
        )


def build_stream_session(
    *,
    session_id: str,
    filename: str,
    file_size: int,
    receiver_public_key: rsa.RSAPublicKey,
    cipher: FileCipher = FileCipher.AES_256_GCM,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    request_id: str | None = None,
    sent_at: int | None = None,
) -> tuple[bytes, StreamCipherContext]:
    """发送端构造待签名的流式元数据头，并初始化分块加密上下文。"""
    if type(file_size) is not int or file_size < 0:
        raise ValueError("文件大小无效")
    if type(chunk_size) is not int or not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError("分块大小超出允许范围")

    chosen_cipher = FileCipher(cipher)
    req_id = request_id or uuid4().hex
    master_key = os.urandom(KEY_SIZE)
    salt = os.urandom(STREAM_SALT_SIZE)
    file_key, nonce_base, fn_nonce = derive_stream_material(master_key, salt)
    ctx = StreamCipherContext(
        cipher=chosen_cipher,
        request_id=req_id,
        file_key=file_key,
        nonce_base=nonce_base,
        filename_nonce=fn_nonce,
    )
    encrypted_filename = ctx.encrypt_filename(filename)
    wrapped_key = receiver_public_key.encrypt(master_key, _oaep())

    header_obj = {
        "version": STREAM_VERSION,
        "action": STREAM_ACTION,
        "session_id": session_id,
        "request_id": req_id,
        "sent_at": int(time.time()) if sent_at is None else sent_at,
        "cipher": chosen_cipher.value,
        "chunk_size": chunk_size,
        "file_size": file_size,
        "salt": base64.b64encode(salt).decode("ascii"),
        "encrypted_key": base64.b64encode(wrapped_key).decode("ascii"),
        "encrypted_filename": base64.b64encode(encrypted_filename).decode("ascii"),
    }
    header_bytes = json.dumps(header_obj, separators=(",", ":")).encode("ascii")
    return header_bytes, ctx


def parse_stream_header(header_bytes: bytes) -> StreamHeader:
    """在 RSA-PSS 验签通过后，严格校验流式元数据头的版本、时间窗与字段格式。"""
    value = json.loads(header_bytes)
    fields = {
        "version", "action", "session_id", "request_id", "sent_at",
        "cipher", "chunk_size", "file_size", "salt", "encrypted_key", "encrypted_filename",
    }
    if not isinstance(value, dict):
        raise ValueError("流式请求头格式无效")
    if type(value.get("version")) is not int or value["version"] != STREAM_VERSION:
        raise ValueError(f"流式协议版本不匹配，接收端要求 v{STREAM_VERSION}")
    if value.keys() != fields or value["action"] != STREAM_ACTION:
        raise ValueError("流式请求头字段缺失或操作无效")
    for field in ("session_id", "request_id"):
        if not isinstance(value[field], str) or not _ID.fullmatch(value[field]):
            raise ValueError("会话编号或请求编号无效")
    now = int(time.time())
    sent_at = value["sent_at"]
    if type(sent_at) is not int or not now - MAX_REQUEST_AGE <= sent_at <= now + FUTURE_CLOCK_SKEW:
        raise ValueError("请求时间戳已过期或超出允许的时钟偏差")
    try:
        cipher = FileCipher(value["cipher"])
    except ValueError as exc:
        raise ValueError("不支持的流式加密算法") from exc
    chunk_size = value["chunk_size"]
    file_size = value["file_size"]
    if type(chunk_size) is not int or not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError("分块大小超出允许范围")
    if type(file_size) is not int or file_size < 0:
        raise ValueError("文件大小字段无效")

    salt = base64.b64decode(value["salt"], validate=True)
    encrypted_key = base64.b64decode(value["encrypted_key"], validate=True)
    encrypted_filename = base64.b64decode(value["encrypted_filename"], validate=True)
    if len(salt) != STREAM_SALT_SIZE:
        raise ValueError("流式派生盐长度无效")
    if not TAG_SIZE < len(encrypted_filename) <= MAX_FILENAME_BYTES + TAG_SIZE:
        raise ValueError("加密文件名长度超出允许范围")

    return StreamHeader(
        session_id=value["session_id"],
        request_id=value["request_id"],
        sent_at=sent_at,
        cipher=cipher,
        chunk_size=chunk_size,
        file_size=file_size,
        salt=salt,
        encrypted_key=encrypted_key,
        encrypted_filename=encrypted_filename,
    )


def open_stream_receiver(header: StreamHeader, private_key: rsa.RSAPrivateKey) -> tuple[str, StreamCipherContext]:
    """接收端解封主密钥、派生分块加密上下文，并解密校验原文件名。"""
    master_key = private_key.decrypt(header.encrypted_key, _oaep())
    if len(master_key) != KEY_SIZE:
        raise ValueError("主密钥长度无效")
    file_key, nonce_base, fn_nonce = derive_stream_material(master_key, header.salt)
    ctx = StreamCipherContext(
        cipher=header.cipher,
        request_id=header.request_id,
        file_key=file_key,
        nonce_base=nonce_base,
        filename_nonce=fn_nonce,
    )
    filename = ctx.decrypt_filename(header.encrypted_filename)
    return filename, ctx


def read_exact(stream: BinaryIO, size: int) -> bytes:
    """从 TCP 字节流中精确读取指定字节数，防止粘包与拆包截断。"""
    if size == 0:
        return b""
    buf = bytearray()
    remaining = size
    while remaining > 0:
        part = stream.read(remaining)
        if not part:
            raise EOFError("数据流提前中断")
        buf.extend(part)
        remaining -= len(part)
    return bytes(buf)

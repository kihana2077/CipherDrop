"""读取文件、加密签名并发送请求，向调用方返回传输编号。"""

import base64
import http.client
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from ..core.crypto import (
    MAX_FILE_SIZE,
    FileCipher,
    encrypt_file,
    load_private_key,
    load_public_key,
    sign_payload,
)
from ..core.protocol import (
    CLOSE_PATH,
    SESSION_HEADER,
    SIGNATURE_HEADER,
    STREAM_TRANSFER_PATH,
    TRANSFER_PATH,
    UNPAIRED_SESSION,
    build_request,
)
from ..core.stream import (
    DEFAULT_CHUNK_SIZE,
    FRAME_LENGTH_SIZE,
    StreamCipherContext,
    build_stream_session,
    chunk_count,
    expected_wire_length,
)


class TransferRejected(ValueError):
    """接收端拒绝传输，保留 HTTP 状态码和响应内容。"""

    def __init__(self, status: int, response: str) -> None:
        self.status = status
        self.response = response
        super().__init__(f"接收端返回 HTTP {status}：{response}")


@dataclass(frozen=True)
class SignedRequest:
    """保留原始签名和请求体，网络重试时重用同一份请求。"""

    path: str
    session_id: str
    body: bytes
    signature: str


def _signed(path: str, session_id: str, body: bytes, key: rsa.RSAPrivateKey) -> SignedRequest:
    return SignedRequest(path, session_id, body, base64.b64encode(sign_payload(body, key)).decode("ascii"))


def prepare_file(
    path: Path,
    receiver_public_key: Path | rsa.RSAPublicKey,
    sender_private_key: Path | rsa.RSAPrivateKey,
    *,
    session_id: str,
    cipher: FileCipher = FileCipher.AES_256_GCM,
    sender_passphrase: str | bytes | None = None,
) -> SignedRequest:
    """生成一次新的发送请求，签名覆盖会话、编号、时间和整个加密包。"""
    with path.open("rb") as file:
        # 多读一个字节即可判断超限，并使读取量有上界。
        data = file.read(MAX_FILE_SIZE + 1)
    if len(data) > MAX_FILE_SIZE:
        raise ValueError("原文件超过 10 MiB")

    # 直接签名即将作为 HTTP 请求体发送的 JSON 字节。
    key = load_public_key(receiver_public_key) if isinstance(receiver_public_key, Path) else receiver_public_key
    signing_key = (
        load_private_key(sender_private_key, passphrase=sender_passphrase)
        if isinstance(sender_private_key, Path) else sender_private_key
    )
    envelope = encrypt_file(data, key, filename=path.name, cipher=cipher)
    body = build_request(session_id, envelope=envelope)
    return _signed(TRANSFER_PATH, session_id, body, signing_key)


def _post(request: SignedRequest, *, host: str, port: int) -> dict:
    connection = http.client.HTTPConnection(host, port, timeout=15)
    try:
        connection.request(
            "POST", request.path, body=request.body,
            headers={
                "Content-Type": "application/json",
                SIGNATURE_HEADER: request.signature,
                SESSION_HEADER: request.session_id,
            },
        )
        response = connection.getresponse()
        status = response.status
        result = response.read().decode("utf-8")
    finally:
        connection.close()
    if status not in {200, 201}:
        raise TransferRejected(status, result)
    try:
        receipt = json.loads(result)
    except ValueError as exc:
        raise ValueError("接收端返回的回执格式无效") from exc
    if not isinstance(receipt, dict):
        raise ValueError("接收端返回的回执格式无效")
    return receipt


def submit_file(request: SignedRequest, *, host: str, port: int) -> str:
    transfer_id = _post(request, host=host, port=port).get("transfer_id")
    if not isinstance(transfer_id, str) or not transfer_id:
        raise ValueError("接收端返回的传输编号无效")
    return transfer_id


def send_file(
    path: Path, receiver_public_key: Path, sender_private_key: Path, *,
    host: str, port: int, session_id: str = UNPAIRED_SESSION,
    cipher: FileCipher = FileCipher.AES_256_GCM,
) -> str:
    request = prepare_file(path, receiver_public_key, sender_private_key, session_id=session_id, cipher=cipher)
    return submit_file(request, host=host, port=port)


@dataclass(frozen=True)
class PreparedStream:
    """保留流式传输签名头与分块加密上下文（仅约 1 KB 内存，不缓存文件内容），支持原请求幂等重试。"""

    path: Path
    session_id: str
    file_size: int
    chunk_size: int
    header_bytes: bytes
    signature: str
    total_wire: int
    context: StreamCipherContext


def prepare_file_stream(
    path: Path,
    receiver_public_key: Path | rsa.RSAPublicKey,
    sender_private_key: Path | rsa.RSAPrivateKey,
    *,
    session_id: str = UNPAIRED_SESSION,
    cipher: FileCipher = FileCipher.AES_256_GCM,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    sender_passphrase: str | bytes | None = None,
    request_id: str | None = None,
) -> PreparedStream:
    """构造流式元数据头与签名，不将大文件读入内存。"""
    file_size = path.stat().st_size
    key = load_public_key(receiver_public_key) if isinstance(receiver_public_key, Path) else receiver_public_key
    signing_key = (
        load_private_key(sender_private_key, passphrase=sender_passphrase)
        if isinstance(sender_private_key, Path) else sender_private_key
    )
    header_bytes, ctx = build_stream_session(
        session_id=session_id,
        filename=path.name,
        file_size=file_size,
        receiver_public_key=key,
        cipher=cipher,
        chunk_size=chunk_size,
        request_id=request_id,
    )
    signature = base64.b64encode(sign_payload(header_bytes, signing_key)).decode("ascii")
    total_wire = expected_wire_length(len(header_bytes), file_size, chunk_size)
    return PreparedStream(
        path=path,
        session_id=session_id,
        file_size=file_size,
        chunk_size=chunk_size,
        header_bytes=header_bytes,
        signature=signature,
        total_wire=total_wire,
        context=ctx,
    )


def submit_file_stream(
    prepared: PreparedStream,
    *,
    host: str,
    port: int,
    on_progress: Callable[[int, int], None] | None = None,
) -> str:
    """逐块读取、AEAD 加密并流式发送 PreparedStream，返回接收端传输编号。"""
    total_chunks = chunk_count(prepared.file_size, prepared.chunk_size)
    connection = http.client.HTTPConnection(host, port, timeout=30)
    try:
        connection.putrequest("POST", STREAM_TRANSFER_PATH)
        connection.putheader("Content-Type", "application/octet-stream")
        connection.putheader("Content-Length", str(prepared.total_wire))
        connection.putheader(SIGNATURE_HEADER, prepared.signature)
        connection.putheader(SESSION_HEADER, prepared.session_id)
        connection.endheaders()

        # 先发送元数据头帧，再逐块读取、加密并立即写出；若接收端提前拒收断连，仍读取其 HTTP 错误响应。
        try:
            connection.send(len(prepared.header_bytes).to_bytes(FRAME_LENGTH_SIZE, "big") + prepared.header_bytes)
            sent_bytes = 0
            if on_progress is not None:
                on_progress(0, prepared.file_size)
            with prepared.path.open("rb") as source:
                for index in range(total_chunks):
                    is_final = index == total_chunks - 1
                    plaintext = b"" if prepared.file_size == 0 else source.read(prepared.chunk_size)
                    if prepared.file_size > 0 and not plaintext:
                        raise ValueError("读取文件时发现文件大小发生变化")
                    ciphertext = prepared.context.encrypt_chunk(index, plaintext, is_final=is_final)
                    connection.send(len(ciphertext).to_bytes(FRAME_LENGTH_SIZE, "big") + ciphertext)
                    sent_bytes += len(plaintext)
                    if on_progress is not None:
                        on_progress(sent_bytes, prepared.file_size)
        except (BrokenPipeError, ConnectionResetError):
            pass

        response = connection.getresponse()
        status = response.status
        result = response.read().decode("utf-8")
    finally:
        connection.close()

    if status not in {200, 201}:
        raise TransferRejected(status, result)
    try:
        receipt = json.loads(result)
    except ValueError as exc:
        raise ValueError("接收端返回的回执格式无效") from exc
    transfer_id = receipt.get("transfer_id") if isinstance(receipt, dict) else None
    if not isinstance(transfer_id, str) or not transfer_id:
        raise ValueError("接收端返回的传输编号无效")
    return transfer_id


def send_file_stream(
    path: Path,
    receiver_public_key: Path | rsa.RSAPublicKey,
    sender_private_key: Path | rsa.RSAPrivateKey,
    *,
    host: str,
    port: int,
    session_id: str = UNPAIRED_SESSION,
    cipher: FileCipher = FileCipher.AES_256_GCM,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    sender_passphrase: str | bytes | None = None,
    on_progress: Callable[[int, int], None] | None = None,
    request_id: str | None = None,
) -> str:
    """以恒定内存分块加密并流式发送任意大小文件，支持实时进度回调。"""
    prepared = prepare_file_stream(
        path, receiver_public_key, sender_private_key,
        session_id=session_id, cipher=cipher, chunk_size=chunk_size,
        sender_passphrase=sender_passphrase, request_id=request_id,
    )
    return submit_file_stream(prepared, host=host, port=port, on_progress=on_progress)


def close_session(
    session_id: str,
    sender_private_key: Path | rsa.RSAPrivateKey,
    *,
    host: str,
    port: int,
    sender_passphrase: str | bytes | None = None,
) -> None:
    body = build_request(session_id)
    signing_key = (
        load_private_key(sender_private_key, passphrase=sender_passphrase)
        if isinstance(sender_private_key, Path) else sender_private_key
    )
    request = _signed(CLOSE_PATH, session_id, body, signing_key)
    _post(request, host=host, port=port)

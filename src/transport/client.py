"""读取文件、加密签名并发送请求，向调用方返回传输编号。"""

import base64
import http.client
import json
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
    CLOSE_PATH, SESSION_HEADER, SIGNATURE_HEADER, TRANSFER_PATH, UNPAIRED_SESSION, build_request,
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

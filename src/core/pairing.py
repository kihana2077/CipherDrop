"""在回环地址上交换公钥，计算六码并由接收端批准临时信任。"""

import base64
import hashlib
import hmac
import json
import secrets
import socket
import time
from collections.abc import Callable
from threading import Event

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .crypto import public_key_der, sign_payload, verify_payload


PAIR_HOST = "127.0.0.1"  # 命令行配对的默认回环地址
PAIR_PORT = 8766  # 与文件传输端口分开
PAIR_TIMEOUT = 120  # 一次配对的总时限，单位为秒
PAIR_VERSION = 2
MAX_MESSAGE_SIZE = 16 * 1024  # 配对消息的最大字节数
RANDOM_SIZE = 16  # 会话编号和随机数均使用 16 字节
CONTEXT = b"hybrid-file-transfer/pair/v2"


class PairingError(ValueError):
    """配对消息无效，或配对未得到双方确认。"""


def _remaining(deadline: float, cancelled: Event | None = None) -> float:
    if cancelled is not None and cancelled.is_set():
        raise PairingError("已取消配对")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("配对已超时")
    return remaining


def _json_bytes(value: dict) -> bytes:
    """固定字段顺序和格式，让两端编码出相同的握手记录。"""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _decode(value: object, size: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise PairingError("配对消息字段格式无效")
    data = base64.b64decode(value, validate=True)
    if size is not None and len(data) != size:
        raise PairingError("配对消息字段长度无效")
    return data


class _Channel:
    """每条消息用 4 字节长度分帧，所有操作共用配对截止时间。"""

    def __init__(self, connection: socket.socket, deadline: float, cancelled: Event | None) -> None:
        self.connection = connection
        self.deadline = deadline
        self.cancelled = cancelled

    def remaining(self) -> float:
        return _remaining(self.deadline, self.cancelled)

    def send(self, message: dict) -> None:
        body = _json_bytes(message)
        if not 0 < len(body) <= MAX_MESSAGE_SIZE:
            raise PairingError("配对消息过大")
        self.connection.settimeout(self.remaining())
        self.connection.sendall(len(body).to_bytes(4, "big") + body)

    def _read(self, length: int) -> bytes:
        data = bytearray()
        while len(data) < length:
            remaining = self.remaining()
            self.connection.settimeout(min(remaining, 0.2) if self.cancelled is not None else remaining)
            try:
                chunk = self.connection.recv(length - len(data))
            except TimeoutError:
                if self.cancelled is None:
                    raise
                continue
            if not chunk:
                raise PairingError("对方结束了配对")
            data.extend(chunk)
        return bytes(data)

    def receive(self, kind: str, *fields: str) -> dict:
        length = int.from_bytes(self._read(4), "big")
        if not 0 < length <= MAX_MESSAGE_SIZE:
            raise PairingError("配对消息长度无效")
        try:
            message = json.loads(self._read(length))
        except (ValueError, RecursionError) as exc:
            raise PairingError("配对消息不是有效的 JSON") from exc
        if isinstance(message, dict) and message == {"type": "cancel"}:
            raise PairingError("对方取消了配对")
        if (
            not isinstance(message, dict)
            or message.get("type") != kind
            or message.keys() != {"type", *fields}
        ):
            raise PairingError("配对消息与当前步骤不匹配")
        return message


def _public_fields(ephemeral: x25519.X25519PrivateKey, key: rsa.RSAPublicKey) -> dict:
    return {
        "ephemeral": _encode(ephemeral.public_key().public_bytes_raw()),
        "key": _encode(public_key_der(key)),
    }


def _peer_keys(message: dict) -> tuple[x25519.X25519PublicKey, rsa.RSAPublicKey]:
    ephemeral = x25519.X25519PublicKey.from_public_bytes(_decode(message["ephemeral"], 32))
    key = serialization.load_der_public_key(_decode(message["key"]))
    if not isinstance(key, rsa.RSAPublicKey):
        raise PairingError("对方提交的长期公钥必须是 RSA 公钥")
    return ephemeral, key


def _commitment(hello: dict, response: dict, receiver_random: bytes) -> bytes:
    return hashlib.sha256(
        CONTEXT + b"/commit/" + _json_bytes({"hello": hello, "response": response})
        + receiver_random
    ).digest()


def _session(
    ephemeral: x25519.X25519PrivateKey, peer: x25519.X25519PublicKey,
    hello: dict, response: dict, sender_random: bytes, receiver_random: bytes,
) -> tuple[bytes, str, bytes]:
    # 记录绑定会话编号、双方角色、临时公钥和后续传输使用的 RSA 公钥。
    transcript = CONTEXT + b"/transcript/" + _json_bytes({
        "hello": hello, "response": response,
        "sender_random": _encode(sender_random), "receiver_random": _encode(receiver_random),
    })
    secret = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=hashlib.sha256(transcript).digest(),
        info=CONTEXT + b"/session",
    ).derive(ephemeral.exchange(peer))
    number = int.from_bytes(hmac.digest(secret, b"display", "sha256"), "big") % 1_000_000
    return transcript, f"{number:06d}", secret


def _confirm(channel: _Channel, approve: Callable[[float], bool]) -> None:
    if not approve(channel.remaining()):
        channel.send({"type": "cancel"})
        raise PairingError("已取消配对")
    channel.remaining()


def _check_tag(secret: bytes, label: bytes, encoded_tag: object) -> None:
    if not hmac.compare_digest(hmac.digest(secret, label, "sha256"), _decode(encoded_tag, 32)):
        raise PairingError("配对确认与当前会话不匹配")


def pair_sender(
    signing_key: rsa.RSAPrivateKey, *, port: int, timeout: int,
    show_code: Callable[[str], None],
    expected_receiver: rsa.RSAPublicKey | None = None,
    on_receiver_key: Callable[[rsa.RSAPublicKey], None] | None = None,
    approve: Callable[[float], bool] | None = None,
    cancelled: Event | None = None, host: str = PAIR_HOST,
) -> str:
    """显示配对码，经公钥预校验或发送端确认，并待接收端批准后返回临时传输会话编号。"""
    if expected_receiver is None and approve is None:
        raise ValueError("必须提供预期接收方公钥或发送端确认回调")
    deadline = time.monotonic() + timeout
    ephemeral = x25519.X25519PrivateKey.generate()
    hello = {
        "type": "hello", "version": PAIR_VERSION, "session": _encode(secrets.token_bytes(RANDOM_SIZE)),
        **_public_fields(ephemeral, signing_key.public_key()),
    }
    with socket.create_connection((host, port), timeout=_remaining(deadline, cancelled)) as connection:
        channel = _Channel(connection, deadline, cancelled)
        channel.send(hello)
        response = channel.receive("challenge", "ephemeral", "key", "commitment")
        commitment = _decode(response.pop("commitment"), 32)
        peer, receiver_key = _peer_keys(response)
        sender_random = secrets.token_bytes(RANDOM_SIZE)
        channel.send({"type": "sender_random", "nonce": _encode(sender_random)})
        receiver_random = _decode(channel.receive("receiver_random", "nonce")["nonce"], RANDOM_SIZE)
        if not hmac.compare_digest(commitment, _commitment(hello, response, receiver_random)):
            raise PairingError("接收端的配对承诺校验失败")
        transcript, code, secret = _session(
            ephemeral, peer, hello, response, sender_random, receiver_random,
        )
        if expected_receiver is not None and public_key_der(receiver_key) != public_key_der(expected_receiver):
            raise PairingError("接收方的公钥与事先核对的公钥不一致")
        if on_receiver_key is not None:
            on_receiver_key(receiver_key)
        show_code(code)
        if approve is not None:
            _confirm(channel, approve)
        channel.send({
            "type": "sender_proof",
            "tag": _encode(hmac.digest(secret, b"sender proof", "sha256")),
            "signature": _encode(sign_payload(transcript, signing_key)),
        })
        approval = channel.receive("receiver_approved", "tag")
        _check_tag(secret, b"receiver approved", approval["tag"])
        channel.send({
            "type": "register_ready",
            "tag": _encode(hmac.digest(secret, b"register ready", "sha256")),
        })
        result = channel.receive("receiver_confirmed", "tag")
        _check_tag(secret, b"receiver confirmed", result["tag"])
        return hmac.digest(secret, b"transfer session", "sha256")[:16].hex()


def pair_receiver(
    receiver_key: rsa.RSAPrivateKey, *, port: int, timeout: int,
    on_listen: Callable[[], None], show_code: Callable[[str], None],
    approve: Callable[[float], bool],
    register_sender: Callable[[str, rsa.RSAPublicKey, str], None],
    cancelled: Event | None = None, host: str = PAIR_HOST,
) -> str:
    """验明发送方持有私钥，并在本地批准后登记临时会话。"""
    deadline = time.monotonic() + timeout
    with socket.create_server((host, port), backlog=1) as listener:
        on_listen()
        while True:
            remaining = _remaining(deadline, cancelled)
            listener.settimeout(min(remaining, 0.2) if cancelled is not None else remaining)
            try:
                connection, address = listener.accept()
            except TimeoutError:
                if cancelled is None:
                    raise
                continue
            break
    with connection:
        channel = _Channel(connection, deadline, cancelled)
        hello = channel.receive("hello", "version", "session", "ephemeral", "key")
        if type(hello["version"]) is not int or hello["version"] != PAIR_VERSION:
            raise PairingError("配对协议版本不匹配")
        _decode(hello["session"], RANDOM_SIZE)
        peer, sender_key = _peer_keys(hello)
        ephemeral = x25519.X25519PrivateKey.generate()
        response = {"type": "challenge", **_public_fields(ephemeral, receiver_key.public_key())}
        # 先承诺接收方随机数，再接收发送方随机数，避免事后挑选。
        receiver_random = secrets.token_bytes(RANDOM_SIZE)
        commitment = _commitment(hello, response, receiver_random)
        channel.send({**response, "commitment": _encode(commitment)})
        sender_random = _decode(channel.receive("sender_random", "nonce")["nonce"], RANDOM_SIZE)
        channel.send({"type": "receiver_random", "nonce": _encode(receiver_random)})
        transcript, code, secret = _session(
            ephemeral, peer, hello, response, sender_random, receiver_random,
        )
        show_code(code)
        confirmation = channel.receive("sender_proof", "tag", "signature")
        _check_tag(secret, b"sender proof", confirmation["tag"])
        try:
            verify_payload(transcript, _decode(confirmation["signature"]), sender_key)
        except InvalidSignature as exc:
            raise PairingError("发送方的配对签名无效") from exc
        _confirm(channel, approve)
        channel.send({
            "type": "receiver_approved",
            "tag": _encode(hmac.digest(secret, b"receiver approved", "sha256")),
        })
        # 写入前确认发起端仍在会话中，避免发起端超时后被迟到的本地批准登记。
        ready = channel.receive("register_ready", "tag")
        _check_tag(secret, b"register ready", ready["tag"])
        channel.remaining()
        session_id = hmac.digest(secret, b"transfer session", "sha256")[:16].hex()
        register_sender(session_id, sender_key, address[0])
        channel.send({
            "type": "receiver_confirmed",
            "tag": _encode(hmac.digest(secret, b"receiver confirmed", "sha256")),
        })
        return session_id

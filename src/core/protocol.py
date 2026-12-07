"""HTTP v4 请求由会话编号、请求编号、时间戳和加密包组成。"""

import json
import re
import time
from dataclasses import dataclass
from uuid import uuid4


TRANSFER_PATH = "/transfer"  # 接收单包加密包的 POST 路径
STREAM_TRANSFER_PATH = "/transfer/stream"  # 接收分块流式二进制加密流的 POST 路径
CLOSE_PATH = "/session/close"  # 认证并结束发送会话
SIGNATURE_HEADER = "X-Transfer-Signature"  # Base64 编码的 RSA-PSS 签名
SESSION_HEADER = "X-Transfer-Session"  # 只用于查找密钥，验签后核对请求体中的会话编号
MAX_REQUEST_SIZE = 15 * 1024 * 1024  # HTTP 请求体上限，包含 Base64 开销
HTTP_VERSION = 4  # 与内层加密包的版本独立管理
MAX_REQUEST_AGE = 120  # 请求有效期，单位为秒
FUTURE_CLOCK_SKEW = 30  # 容忍发送端时钟最多快 30 秒
UNPAIRED_SESSION = "0" * 32  # 用于给未配对的单次发送返回明确的拒绝信息
_ID = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class TransferRequest:
    session_id: str
    request_id: str
    sent_at: int
    action: str
    envelope: str | None


def build_request(session_id: str, *, envelope: bytes | None = None) -> bytes:
    """生成待签名的请求体，每次主动发送使用一个新的请求编号。"""
    return json.dumps({
        "version": HTTP_VERSION,
        "session_id": session_id,
        "request_id": uuid4().hex,
        "sent_at": int(time.time()),
        "action": "send" if envelope is not None else "close",
        "envelope": envelope.decode("ascii") if envelope is not None else None,
    }, separators=(",", ":")).encode("ascii")


def parse_request(payload: bytes) -> TransferRequest:
    """在验签后检查版本、时间窗口和请求字段。"""
    value = json.loads(payload)
    fields = {"version", "session_id", "request_id", "sent_at", "action", "envelope"}
    if not isinstance(value, dict):
        raise ValueError("请求格式无效")
    if type(value.get("version")) is not int or value["version"] != HTTP_VERSION:
        raise ValueError(f"缺少协议版本或版本不匹配，接收端要求 v{HTTP_VERSION}")
    if value.keys() != fields:
        raise ValueError("请求字段缺失或格式无效")
    for field in ("session_id", "request_id"):
        if not isinstance(value[field], str) or not _ID.fullmatch(value[field]):
            raise ValueError("会话编号或请求编号无效")
    now = int(time.time())
    sent_at = value["sent_at"]
    if type(sent_at) is not int or not now - MAX_REQUEST_AGE <= sent_at <= now + FUTURE_CLOCK_SKEW:
        raise ValueError("请求时间戳已过期或超出允许的时钟偏差")
    action, envelope = value["action"], value["envelope"]
    if not (action == "send" and isinstance(envelope, str) or action == "close" and envelope is None):
        raise ValueError("请求操作或加密包无效")
    return TransferRequest(value["session_id"], value["request_id"], sent_at, action, envelope)

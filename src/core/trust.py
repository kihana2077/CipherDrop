"""仅在接收端内存中保存本次配对的公钥，按空闲时间遗忘。"""

import time
from dataclasses import dataclass
from threading import Lock

from cryptography.hazmat.primitives.asymmetric import rsa

from .crypto import key_fingerprint


@dataclass(frozen=True)
class TrustedSession:
    sender_id: str
    public_key: rsa.RSAPublicKey
    expires_at: float  # 单调时钟的截止时间，不随系统时间调整而变化


class SessionTrust:
    def __init__(self, idle_timeout: int = 600) -> None:
        self.idle_timeout = idle_timeout
        self._sessions: dict[str, TrustedSession] = {}
        self._lock = Lock()

    def authorize(self, session_id: str, public_key: rsa.RSAPublicKey) -> None:
        with self._lock:
            self._sessions[session_id] = TrustedSession(
                key_fingerprint(public_key), public_key, time.monotonic() + self.idle_timeout,
            )

    def _active(self, session_id: str, now: float) -> TrustedSession | None:
        session = self._sessions.get(session_id)
        if session is not None and session.expires_at <= now:
            del self._sessions[session_id]
            return None
        return session

    def lookup(self, session_id: str) -> TrustedSession | None:
        with self._lock:
            return self._active(session_id, time.monotonic())

    def renew(self, session_id: str) -> None:
        with self._lock:
            now = time.monotonic()
            session = self._active(session_id, now)
            if session is not None:
                self._sessions[session_id] = TrustedSession(
                    session.sender_id, session.public_key, now + self.idle_timeout,
                )

    def forget(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def expire(self) -> None:
        with self._lock:
            now = time.monotonic()
            for session_id in tuple(self._sessions):
                self._active(session_id, now)

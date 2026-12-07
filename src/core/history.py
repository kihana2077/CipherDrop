"""SQLite 只保存设备记录和收件去重状态。"""

import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4


@dataclass(frozen=True)
class RequestClaim:
    transfer_id: str
    is_new: bool
    is_saved: bool


class RequestConflict(ValueError):
    """同一个请求编号对应了不同的请求内容。"""


class TransferHistory:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS devices (
                    receiver_id TEXT NOT NULL,
                    sender_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    last_ip TEXT NOT NULL,
                    last_seen INTEGER NOT NULL,
                    PRIMARY KEY (receiver_id, sender_id)
                );
                CREATE TABLE IF NOT EXISTS received_requests (
                    session_id TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    sent_at INTEGER NOT NULL,
                    received_at INTEGER NOT NULL,
                    payload_hash TEXT NOT NULL,
                    transfer_id TEXT NOT NULL,
                    saved INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (session_id, request_id)
                );
            """)

    @contextmanager
    def _connect(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            yield db

    def remember_device(self, receiver_id: str, sender_id: str, name: str, ip: str) -> None:
        with self._connect() as db:
            db.execute(
                """INSERT INTO devices VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(receiver_id, sender_id) DO UPDATE
                   SET name=excluded.name, last_ip=excluded.last_ip, last_seen=excluded.last_seen""",
                (receiver_id, sender_id, name, ip, int(time.time())),
            )

    def devices(self) -> list[tuple[str, str, str, str, int]]:
        with self._connect() as db:
            return db.execute(
                "SELECT receiver_id, sender_id, name, last_ip, last_seen FROM devices ORDER BY last_seen DESC"
            ).fetchall()

    def claim(self, session_id: str, request_id: str, sent_at: int, payload_hash: str) -> RequestClaim:
        """用唯一主键抢占请求编号，重复请求读取原状态。"""
        transfer_id = uuid4().hex
        with self._connect() as db:
            row = db.execute(
                """INSERT INTO received_requests
                   (session_id, request_id, sent_at, received_at, payload_hash, transfer_id)
                   VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(session_id, request_id) DO NOTHING""",
                (session_id, request_id, sent_at, int(time.time()), payload_hash, transfer_id),
            )
            if row.rowcount:
                return RequestClaim(transfer_id, True, False)
            previous_hash, previous_id, saved = db.execute(
                """SELECT payload_hash, transfer_id, saved FROM received_requests
                   WHERE session_id = ? AND request_id = ?""",
                (session_id, request_id),
            ).fetchone()
            if previous_hash != payload_hash:
                raise RequestConflict("请求编号已用于其他请求")
            return RequestClaim(previous_id, False, bool(saved))

    def mark_saved(self, session_id: str, request_id: str, receiver_id: str,
                   sender_id: str, ip: str) -> None:
        with self._connect() as db:
            db.execute(
                "UPDATE received_requests SET saved = 1 WHERE session_id = ? AND request_id = ?",
                (session_id, request_id),
            )
            db.execute(
                "UPDATE devices SET last_ip = ?, last_seen = ? WHERE receiver_id = ? AND sender_id = ?",
                (ip, int(time.time()), receiver_id, sender_id),
            )

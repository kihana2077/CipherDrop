"""验证 SQLite 去重、设备记录和签名请求的时间窗口。"""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.core.history import RequestConflict, TransferHistory
from src.core.protocol import build_request, parse_request


class HistoryTests(unittest.TestCase):
    def test_repeated_request_uses_original_receipt(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "history.sqlite3"
            history = TransferHistory(path)
            claim = history.claim("session", "request", 100, "body-a")
            self.assertTrue(claim.is_new)
            pending = history.claim("session", "request", 100, "body-a")
            self.assertFalse(pending.is_new or pending.is_saved)
            history.mark_saved("session", "request", "receiver", "sender", "127.0.0.1")
            saved = TransferHistory(path).claim("session", "request", 100, "body-a")
            self.assertEqual(saved.transfer_id, claim.transfer_id)
            self.assertTrue(saved.is_saved)
            with self.assertRaises(RequestConflict):
                history.claim("session", "request", 100, "body-b")

    def test_requests_outside_the_time_window_are_refused(self):
        with patch("src.core.protocol.time.time", return_value=1000):
            request = build_request("1" * 32, envelope=b"{}")
        for now in (969, 1121):
            with self.subTest(now=now), patch("src.core.protocol.time.time", return_value=now):
                with self.assertRaisesRegex(ValueError, "时间戳"):
                    parse_request(request)
        with patch("src.core.protocol.time.time", return_value=1050):
            self.assertEqual(parse_request(request).sent_at, 1000)

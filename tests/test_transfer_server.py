"""验证无控制台桌面环境下（sys.stderr 为 None）接收端仍能完整返回 HTTP 回执。"""

import socket
import sys
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.core.trust import SessionTrust
from src.transport.client import prepare_file, submit_file
from src.core.crypto import generate_key_pair, load_private_key, load_public_key
from src.core.history import TransferHistory
from src.transport.server import create_server


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class TransferServerTests(unittest.TestCase):
    def test_server_returns_receipt_when_stderr_is_none(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            generate_key_pair(root / "receiver", role="receiver")
            generate_key_pair(root / "sender", role="sender")
            recv_priv = load_private_key(root / "receiver" / "receiver-private.pem")
            recv_pub = load_public_key(root / "receiver" / "receiver-public.pem")
            send_pub = load_public_key(root / "sender" / "sender-public.pem")
            send_priv_path = root / "sender" / "sender-private.pem"

            sample = root / "hello.txt"
            sample.write_bytes(b"windowed-mode-ok")

            session_id = "a" * 32
            trust = SessionTrust(idle_timeout=600)
            trust.authorize(session_id, send_pub)
            history = TransferHistory(root / "history.sqlite3")
            port = _free_port()
            server = create_server(
                "127.0.0.1", port, private_key=recv_priv, trust=trust,
                history=history, output_dir=root / "received",
            )
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                req = prepare_file(sample, recv_pub, send_priv_path, session_id=session_id)
                with patch.object(sys, "stderr", None):
                    transfer_id = submit_file(req, host="127.0.0.1", port=port)
                self.assertEqual((root / "received" / transfer_id / "hello.txt").read_bytes(), b"windowed-mode-ok")
            finally:
                server.shutdown()
                worker.join(timeout=5)
                server.server_close()

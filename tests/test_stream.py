"""验证分块流式 AEAD（v5）的正确性、进度回调、幂等去重及抗篡改/抗乱序/抗截断能力。"""

import base64
import hashlib
import http.client
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from cryptography.hazmat.primitives.asymmetric import rsa

from src.core.crypto import FileCipher, sign_payload
from src.core.history import TransferHistory
from src.core.protocol import SESSION_HEADER, SIGNATURE_HEADER, STREAM_TRANSFER_PATH
from src.core.stream import (
    FRAME_LENGTH_SIZE,
    build_stream_session,
    chunk_count,
    expected_wire_length,
)
from src.core.trust import SessionTrust
from src.transport.client import TransferRejected, prepare_file_stream, send_file_stream, submit_file_stream
from src.transport.server import create_server


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class StreamTransferTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.recv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.send_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.trust = SessionTrust(idle_timeout=600)
        self.session_id = "ab" * 16
        self.trust.authorize(self.session_id, self.send_key.public_key())
        self.history = TransferHistory(self.root / "history.sqlite3")
        self.output_dir = self.root / "received"
        self.server = create_server(
            "127.0.0.1", 0,
            private_key=self.recv_key,
            trust=self.trust,
            history=self.history,
            output_dir=self.output_dir,
            max_file_size=20 * 1024 * 1024,
        )
        self.port = self.server.server_address[1]
        self._thread = Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)
        self._tmp.cleanup()

    def _raw_stream_post(self, body: bytes, signature: str, *, content_length: int | None = None) -> tuple[int, str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest("POST", STREAM_TRANSFER_PATH)
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Content-Length", str(len(body) if content_length is None else content_length))
            conn.putheader(SIGNATURE_HEADER, signature)
            conn.putheader(SESSION_HEADER, self.session_id)
            conn.endheaders()
            try:
                conn.send(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            resp = conn.getresponse()
            return resp.status, resp.read().decode("utf-8")
        finally:
            conn.close()

    def test_stream_round_trip_empty_exact_and_multichunk_both_ciphers(self):
        cases = [
            ("空文件.txt", b"", FileCipher.AES_256_GCM, 4096),
            ("对齐两块.bin", os.urandom(8192), FileCipher.AES_256_GCM, 4096),
            ("多块中文测试.dat", os.urandom(4096 * 3 + 777), FileCipher.CHACHA20_POLY1305, 4096),
        ]
        for filename, data, cipher, csize in cases:
            src_path = self.root / filename
            src_path.write_bytes(data)
            progress_events: list[tuple[int, int]] = []
            tid = send_file_stream(
                src_path, self.recv_key.public_key(), self.send_key,
                host="127.0.0.1", port=self.port, session_id=self.session_id,
                cipher=cipher, chunk_size=csize,
                on_progress=lambda s, t: progress_events.append((s, t)),
            )
            saved = self.output_dir / tid / filename
            self.assertTrue(saved.is_file())
            self.assertEqual(saved.read_bytes(), data)
            self.assertEqual(progress_events[0], (0, len(data)))
            self.assertEqual(progress_events[-1], (len(data), len(data)))

    def test_stream_large_15mib_exceeds_legacy_10mib_limit(self):
        src_path = self.root / "large_15mib.bin"
        src_path.write_bytes(os.urandom(15 * 1024 * 1024 + 123))
        tid = send_file_stream(
            src_path, self.recv_key.public_key(), self.send_key,
            host="127.0.0.1", port=self.port, session_id=self.session_id,
            cipher=FileCipher.CHACHA20_POLY1305,
        )
        saved = self.output_dir / tid / "large_15mib.bin"
        self.assertTrue(saved.is_file())
        self.assertEqual(_sha256(saved), _sha256(src_path))

    def test_stream_idempotent_retry_and_request_conflict(self):
        src_path = self.root / "retry.bin"
        src_path.write_bytes(os.urandom(10_000))
        prepared = prepare_file_stream(
            src_path, self.recv_key.public_key(), self.send_key,
            session_id=self.session_id, chunk_size=4096,
        )
        tid1 = submit_file_stream(prepared, host="127.0.0.1", port=self.port)
        tid2 = submit_file_stream(prepared, host="127.0.0.1", port=self.port)
        self.assertEqual(tid1, tid2)
        self.assertEqual(len(list(self.output_dir.iterdir())), 1)

        # 复用同一个 request_id 发送不同请求头 -> 409 Conflict
        with self.assertRaises(TransferRejected) as ctx:
            send_file_stream(
                src_path, self.recv_key.public_key(), self.send_key,
                host="127.0.0.1", port=self.port, session_id=self.session_id,
                chunk_size=4096, request_id=prepared.context.request_id,
            )
        self.assertEqual(ctx.exception.status, 409)

    def test_stream_rejects_oversized_file_immediately_with_zero_residual(self):
        big_path = self.root / "too_big.bin"
        # 服务端上限 20 MiB，构造 20 MiB + 1 B
        big_path.write_bytes(b"a" * (20 * 1024 * 1024 + 1))
        with self.assertRaises(TransferRejected) as ctx:
            send_file_stream(
                big_path, self.recv_key.public_key(), self.send_key,
                host="127.0.0.1", port=self.port, session_id=self.session_id,
            )
        self.assertEqual(ctx.exception.status, 413)
        self.assertEqual(list(self.output_dir.iterdir()), [])

    def test_stream_blocks_chunk_tamper_reorder_and_truncation(self):
        chunk_size = 4096
        raw_chunks = [b"A" * chunk_size, b"B" * chunk_size, b"C" * 512]
        file_size = sum(len(c) for c in raw_chunks)

        def build_frames():
            header_bytes, ctx = build_stream_session(
                session_id=self.session_id, filename="attack.bin", file_size=file_size,
                receiver_public_key=self.recv_key.public_key(), cipher=FileCipher.AES_256_GCM,
                chunk_size=chunk_size,
            )
            sig = base64.b64encode(sign_payload(header_bytes, self.send_key)).decode("ascii")
            header_frame = len(header_bytes).to_bytes(FRAME_LENGTH_SIZE, "big") + header_bytes
            frames = []
            for idx, plain in enumerate(raw_chunks):
                ct = ctx.encrypt_chunk(idx, plain, is_final=(idx == len(raw_chunks) - 1))
                frames.append(len(ct).to_bytes(FRAME_LENGTH_SIZE, "big") + ct)
            return header_bytes, header_frame, frames, sig

        # 1. 分块 1 比特篡改
        _, hframe, frames, sig = build_frames()
        tampered = bytearray(frames[1])
        tampered[-1] ^= 0xFF
        frames[1] = bytes(tampered)
        status, _ = self._raw_stream_post(hframe + b"".join(frames), sig)
        self.assertEqual(status, 400)
        self.assertEqual(list(self.output_dir.iterdir()), [])

        # 2. 分块顺序调换（交换 Chunk 0 与 Chunk 1）
        _, hframe, frames, sig = build_frames()
        frames[0], frames[1] = frames[1], frames[0]
        status, _ = self._raw_stream_post(hframe + b"".join(frames), sig)
        self.assertEqual(status, 400)
        self.assertEqual(list(self.output_dir.iterdir()), [])

        # 3. 尾部截断攻击（只发前两块，Content-Length 诚实或丢弃最后一块）
        hbytes, hframe, frames, sig = build_frames()
        # 情况 A：声明截短后的 Content-Length -> 与元信息计算出的总长不符，立即 400
        truncated_body = hframe + frames[0] + frames[1]
        status, _ = self._raw_stream_post(truncated_body, sig)
        self.assertEqual(status, 400)
        self.assertEqual(list(self.output_dir.iterdir()), [])

        # 情况 B：伪造合法 Content-Length 但中途断开（缺末块）-> 接收端校验失败并清零临时文件
        hbytes, hframe, frames, sig = build_frames()
        full_len = expected_wire_length(len(hbytes), file_size, chunk_size)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            conn.putrequest("POST", STREAM_TRANSFER_PATH)
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Content-Length", str(full_len))
            conn.putheader(SIGNATURE_HEADER, sig)
            conn.putheader(SESSION_HEADER, self.session_id)
            conn.endheaders()
            conn.send(hframe + frames[0] + frames[1])
        finally:
            conn.close()
        # 发一个正常请求确保服务端处理完上一个断连并完成清理
        ok_path = self.root / "probe.txt"
        ok_path.write_bytes(b"ok")
        tid = send_file_stream(
            ok_path, self.recv_key.public_key(), self.send_key,
            host="127.0.0.1", port=self.port, session_id=self.session_id,
        )
        # 接收目录里只能有 probe.txt，绝不能留下 attack.bin 或 .tmp 脏文件
        self.assertEqual(sorted(p.name for p in self.output_dir.iterdir()), [tid])

    def test_stream_blocks_invalid_signature_and_unpaired_session(self):
        src_path = self.root / "auth.txt"
        src_path.write_bytes(b"secret")
        with self.assertRaises(TransferRejected) as ctx:
            send_file_stream(
                src_path, self.recv_key.public_key(), self.send_key,
                host="127.0.0.1", port=self.port, session_id="0" * 32,
            )
        self.assertEqual(ctx.exception.status, 403)

        prepared = prepare_file_stream(
            src_path, self.recv_key.public_key(), self.send_key, session_id=self.session_id,
        )
        bad_sig = base64.b64encode(b"\x00" * 256).decode("ascii")
        hframe = len(prepared.header_bytes).to_bytes(FRAME_LENGTH_SIZE, "big") + prepared.header_bytes
        ct = prepared.context.encrypt_chunk(0, b"secret", is_final=True)
        cframe = len(ct).to_bytes(FRAME_LENGTH_SIZE, "big") + ct
        status, _ = self._raw_stream_post(hframe + cframe, bad_sig)
        self.assertEqual(status, 403)
        self.assertEqual(list(self.output_dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()

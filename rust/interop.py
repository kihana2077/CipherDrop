"""Local integration test against the Python implementation in the repository root. Run with python -B."""
import sys, subprocess, tempfile, threading, time, os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))
from src.core import pairing, crypto, trust, history
from src.transport import client, server

HOST = "127.0.0.1"
EXE = Path(os.getenv("CARGO_TARGET_DIR", ROOT / "target")) / "release/drop-cli.exe"

def run(folder, sending, algo, size, replay=False):
    src = folder / "测试.bin"
    src.write_bytes(os.urandom(size))
    batch = [src]
    for name, data in [("notes.txt", b"second"), ("empty.bin", b"")]:
        path = folder / name
        path.write_bytes(data)
        batch.append(path)
    dest = folder / "out"
    dest.mkdir()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    codes = []
    peers = []
    def start():
        args = [EXE, "send" if sending else "receive", HOST]
        args.extend(batch if sending else [dest])
        if sending and algo.value.startswith("cha"):
            args.append("--chacha")
        return subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    def approve(_):
        line = proc.stdout.readline().decode().strip()
        assert line == "CODE " + codes[0], (codes, line)
        proc.stdin.write((codes[0] + "\n").encode())
        proc.stdin.flush()
        return True

    if sending:
        sessions = trust.SessionTrust()
        with server.create_server(HOST, 8765, private_key=key, trust=sessions,
                                  history=history.TransferHistory(folder / "db"), output_dir=dest) as http:
            http.timeout = 8
            ready = threading.Event()
            with ThreadPoolExecutor(1) as pool:
                future = pool.submit(pairing.pair_receiver, key, port=8766, timeout=12,
                    on_listen=ready.set, show_code=codes.append, approve=lambda _: True,
                    register_sender=lambda sid, k, addr: sessions.authorize(sid, k))
                assert ready.wait(3)
                proc = start()
                while not codes and not future.done():
                    time.sleep(.02)
                if not codes:
                    future.result()
                approve(None)
                future.result()
                for _ in range(len(batch) + 1):
                    http.handle_request()
                assert sessions.lookup(future.result()) is None
    else:
        proc = start()
        time.sleep(.45)
        sid = pairing.pair_sender(key, port=8766, timeout=12, show_code=codes.append,
                                  approve=approve, on_receiver_key=peers.append)
        for path in batch:
            req = client.prepare_file_stream(path, peers[0], key, session_id=sid, cipher=algo)
            client.submit_file_stream(req, host=HOST, port=8765)
        if replay:
            try:
                client.submit_file_stream(req, host=HOST, port=8765)
            except (OSError, client.TransferRejected):
                pass
            else:
                raise AssertionError("Duplicate transfer accepted")
            assert proc.wait(6) != 0
            assert len(list(dest.iterdir())) == len(batch)
            print("PASS duplicate request rejected")
            return
        client.close_session(sid, key, host=HOST, port=8765)
    assert proc.wait(6) == 0
    for path in batch:
        files = list(dest.rglob(path.name))
        assert len(files) == 1 and files[0].read_bytes() == path.read_bytes()
    print("PASS", "Rust -> Python" if sending else "Python -> Rust", algo.value, size)

if __name__ == "__main__":
    for direction in [True, False]:
        for cipher in crypto.FileCipher:
            for n in [0, 2097173]:
                with tempfile.TemporaryDirectory() as folder:
                    run(Path(folder), direction, cipher, n)
    with tempfile.TemporaryDirectory() as folder:
        run(Path(folder), False, crypto.FileCipher.AES_256_GCM, 13, replay=True)

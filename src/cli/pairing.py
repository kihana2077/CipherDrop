"""在终端显示配对码，由接收端单向批准临时会话。"""

import argparse
import http.client
import json
import select
import sqlite3
import sys
from pathlib import Path
from threading import Event, Thread

from ..core.trust import SessionTrust
from ..transport.client import TransferRejected, close_session, prepare_file_stream, submit_file_stream
from ..core.crypto import FileCipher, key_fingerprint, load_private_key, load_public_key
from ..core.history import TransferHistory
from ..core.pairing import PAIR_HOST, PAIR_PORT, PAIR_TIMEOUT, pair_receiver, pair_sender
from ..core.protocol import STREAM_TRANSFER_PATH, TRANSFER_PATH
from ..core.stream import DEFAULT_STREAM_MAX_FILE_SIZE, MAX_STREAM_FILE_SIZE
from ..transport.server import create_server


def _show_code(code: str) -> None:
    print(f"配对码：{code}", flush=True)


def _approve(timeout: float) -> bool:
    print("核对发送端配对码后，在这里输入 y 确认，输入 n 取消。", flush=True)
    if sys.platform == "win32":
        answer: list[str] = []
        done = Event()

        def _read_line() -> None:
            answer.append(sys.stdin.readline())
            done.set()

        Thread(target=_read_line, daemon=True).start()
        if not done.wait(timeout):
            raise TimeoutError("配对已超时")
        return (answer[0] if answer else "").strip().lower() == "y"

    readable, _, _ = select.select([sys.stdin], [], [], timeout)
    if not readable:
        raise TimeoutError("配对已超时")
    return sys.stdin.readline().strip().lower() == "y"


def run_receiver(args: argparse.Namespace) -> None:
    private_key = load_private_key(args.private_key)
    receiver_id = key_fingerprint(private_key.public_key())
    history = TransferHistory(args.history_db)
    trust = SessionTrust(args.idle_timeout)

    def register(session_id, public_key, peer_ip):
        sender_id = key_fingerprint(public_key)
        history.remember_device(receiver_id, sender_id, args.name, peer_ip)
        trust.authorize(session_id, public_key)

    def on_listen():
        print(f"等待配对 {PAIR_HOST}:{args.pair_port}", flush=True)

    with create_server(
        args.host, args.port, private_key=private_key, trust=trust,
        history=history, output_dir=args.output,
        max_file_size=args.max_mib * 1024 * 1024,
    ) as server:
        print(f"监听 http://{args.host}:{args.port}{TRANSFER_PATH} & {STREAM_TRANSFER_PATH}", flush=True)
        print(f"接收目录 {args.output.resolve()}", flush=True)
        if not args.pair and args.command != "pair-receive":
            server.serve_forever()
            return
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            while True:
                try:
                    pair_receiver(
                        private_key, port=args.pair_port, timeout=args.timeout,
                        on_listen=on_listen, show_code=_show_code, approve=_approve,
                        register_sender=register,
                    )
                    print("配对成功，已在内存登记临时信任。", flush=True)
                except (OSError, ValueError, sqlite3.Error) as exc:
                    print(f"配对结束：{exc}", flush=True)
                print("接收端继续运行。输入 pair 重新打开配对窗口，输入 quit 退出。", flush=True)
                if input().strip() != "pair":
                    break
        except (EOFError, KeyboardInterrupt):
            pass
        finally:
            server.shutdown()
            worker.join()


def run_sender(args: argparse.Namespace) -> None:
    signing_key = load_private_key(args.sender_private_key)
    receiver_key = load_public_key(args.receiver_public_key)
    session_id = pair_sender(
        signing_key, port=args.port, timeout=args.timeout, show_code=_show_code,
        expected_receiver=receiver_key,
    )
    print("配对成功。输入 send 文件路径、retry 重试同一请求，或 quit 退出。", flush=True)

    # 只保留最近一次请求。retry 重用原始签名、编号和时间戳。
    last_request = None
    try:
        while True:
            action, _, argument = input().strip().partition(" ")
            if action == "quit":
                break
            try:
                if action == "send" and argument:
                    last_request = prepare_file_stream(
                        Path(argument), args.receiver_public_key, args.sender_private_key,
                        session_id=session_id, cipher=args.cipher,
                    )
                elif action != "retry" or last_request is None:
                    print("请输入 send 文件路径、retry 或 quit。", flush=True)
                    continue
                transfer_id = submit_file_stream(last_request, host=args.host, port=args.transfer_port)
                print(json.dumps({"transfer_id": transfer_id}), flush=True)
            except TransferRejected as exc:
                print(f"失败：{exc}", flush=True)
                if exc.status == 403:
                    break
            except (OSError, ValueError, http.client.HTTPException) as exc:
                print(f"失败：{exc}", flush=True)
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        try:
            close_session(
                session_id, args.sender_private_key, host=args.host, port=args.transfer_port,
            )
            print("已关闭会话，接收端已撤销临时信任。", flush=True)
        except TransferRejected as exc:
            if exc.status != 403:
                print(f"关闭会话失败：{exc}", file=sys.stderr)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            print(f"关闭会话失败：{exc}", file=sys.stderr)


def add_pairing_commands(
    commands, *, receiver_key_dir: Path, sender_key_dir: Path, history_db: Path,
    output_dir: Path, default_host: str, transfer_port: int,
) -> None:
    """配对与收件共用一个接收进程，信任随进程结束。"""
    receiver = commands.add_parser("serve", aliases=["pair-receive"], help="启动临时信任接收服务")
    receiver.add_argument("--private-key", type=Path, default=receiver_key_dir / "receiver-private.pem")
    receiver.add_argument("--history-db", type=Path, default=history_db)
    receiver.add_argument("--output", type=Path, default=output_dir)
    receiver.add_argument("--name", default="配对发送端", help="设备记录中的显示名称")
    receiver.add_argument("--host", default=default_host, help="文件服务监听地址")
    receiver.add_argument("--port", type=int, default=transfer_port, help="文件传输端口")
    receiver.add_argument("--pair", action="store_true", help="启动时打开配对窗口")
    receiver.add_argument("--pair-port", type=int, default=PAIR_PORT, help="本机配对端口")
    receiver.add_argument("--idle-timeout", type=int, default=600, help="会话空闲时限，单位为秒")
    receiver.add_argument("--timeout", type=int, default=PAIR_TIMEOUT, help="配对时限，单位为秒")
    receiver.add_argument(
        "--max-mib", type=int, default=DEFAULT_STREAM_MAX_FILE_SIZE // (1024 * 1024),
        help=f"单文件接收上限（MiB，1-{MAX_STREAM_FILE_SIZE // (1024 * 1024)}）",
    )
    receiver.set_defaults(action=run_receiver)

    sender = commands.add_parser("pair-send", help="配对后进入交互发送，退出时撤销会话")
    sender.add_argument("--sender-private-key", type=Path, default=sender_key_dir / "sender-private.pem")
    sender.add_argument("--receiver-public-key", type=Path,
                        default=receiver_key_dir / "receiver-public.pem",
                        help="事先核对过的接收方公钥")
    sender.add_argument("--port", type=int, default=PAIR_PORT, help="本机配对端口")
    sender.add_argument("--host", default=default_host, help="文件服务地址")
    sender.add_argument("--transfer-port", type=int, default=transfer_port, help="文件传输端口")
    sender.add_argument("--timeout", type=int, default=PAIR_TIMEOUT, help="配对时限，单位为秒")
    sender.add_argument("--cipher", type=FileCipher, choices=tuple(FileCipher),
                        default=FileCipher.AES_256_GCM, help="文件加密算法")
    sender.set_defaults(action=run_sender)

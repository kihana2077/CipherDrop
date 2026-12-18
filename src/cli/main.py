"""解析命令行参数，调用传输模块并输出结果。"""

import argparse
import http.client
import json
import sqlite3
import sys
from pathlib import Path

# 同时支持直接运行文件和通过 -m 运行模块。
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    __package__ = "src.cli"

from .pairing import add_pairing_commands
from ..transport.client import send_file
from ..core.crypto import (
    FileCipher,
    KeyPassphraseError,
    generate_key_pair,
    key_fingerprint,
    load_public_key,
)
from ..core.history import TransferHistory


DEFAULT_HOST = "127.0.0.1"  # 默认文件传输地址
PORT = 8765  # 默认文件传输端口
_IS_PACKAGED = getattr(sys, "frozen", False) or "__compiled__" in globals()
DATA_DIR = (Path.cwd() / "cipherdrop-data") if _IS_PACKAGED else (Path(__file__).resolve().parents[2] / "data")
RECEIVER_KEY_DIR = DATA_DIR / "keys" / "receiver"
SENDER_KEY_DIR = DATA_DIR / "keys" / "sender"
HISTORY_DB = DATA_DIR / "keys" / "transfer_history.sqlite3"  # 设备记录与去重日志


def main() -> None:
    parser = argparse.ArgumentParser(description="混合加密文件传输")
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser("keygen", help="生成接收端密钥对")
    keygen.add_argument("--key-dir", type=Path, default=RECEIVER_KEY_DIR)
    sender_keygen = commands.add_parser("keygen-sender", help="生成发送端签名密钥对")
    sender_keygen.add_argument("--key-dir", type=Path, default=SENDER_KEY_DIR)
    add_pairing_commands(
        commands, receiver_key_dir=RECEIVER_KEY_DIR, sender_key_dir=SENDER_KEY_DIR,
        history_db=HISTORY_DB, output_dir=DATA_DIR / "received",
        default_host=DEFAULT_HOST, transfer_port=PORT,
    )

    sender = commands.add_parser("send", help="尝试单次发送，未配对时会被接收端拒绝")
    sender.add_argument("file", type=Path)
    sender.add_argument("--public-key", type=Path, default=RECEIVER_KEY_DIR / "receiver-public.pem")
    sender.add_argument("--sender-private-key", type=Path, default=SENDER_KEY_DIR / "sender-private.pem")
    sender.add_argument("--host", default=DEFAULT_HOST)
    sender.add_argument("--port", type=int, default=PORT)
    sender.add_argument("--cipher", type=FileCipher, choices=tuple(FileCipher),
                        default=FileCipher.AES_256_GCM, help="文件加密算法")

    devices = commands.add_parser("devices", help="查看接收端保存的设备记录")
    devices.add_argument("--history-db", type=Path, default=HISTORY_DB)
    trust = commands.add_parser("trust", help="查看设备记录或核对公钥指纹")
    trust.add_argument("--history-db", type=Path, default=HISTORY_DB)
    trust_commands = trust.add_subparsers(dest="trust_action", required=True)
    fingerprint = trust_commands.add_parser("fingerprint", help="显示公钥的 SHA-256 指纹")
    fingerprint.add_argument("public_key", type=Path)
    trust_commands.add_parser("list", help="显示记录过的设备")

    args = parser.parse_args()
    for name in ("port", "pair_port", "transfer_port"):
        if hasattr(args, name) and not 1 <= getattr(args, name) <= 65535:
            parser.error("端口必须在 1 到 65535 之间")
    for name in ("timeout", "idle_timeout"):
        if hasattr(args, name) and getattr(args, name) <= 0:
            parser.error("时限必须大于 0")

    try:
        if args.command in {"keygen", "keygen-sender"}:
            role = "receiver" if args.command == "keygen" else "sender"
            generate_key_pair(args.key_dir, role=role)
            print(f"密钥已生成到 {args.key_dir.resolve()}")
        elif hasattr(args, "action"):
            args.action(args)
        elif args.command == "send":
            transfer_id = send_file(
                args.file, args.public_key, args.sender_private_key, host=args.host, port=args.port,
                cipher=args.cipher,
            )
            print(json.dumps({"transfer_id": transfer_id}))
        elif args.command == "trust" and args.trust_action == "fingerprint":
            print(key_fingerprint(load_public_key(args.public_key)))
        else:
            fields = ("receiver_id", "sender_id", "name", "last_ip", "last_seen")
            entries = TransferHistory(args.history_db).devices()
            print(json.dumps([dict(zip(fields, row)) for row in entries], ensure_ascii=False, indent=2))
    except TimeoutError:
        parser.exit(1, "失败：等待操作超时\n")
    except KeyboardInterrupt:
        parser.exit(1, "已取消操作\n")
    except (OSError, ValueError, KeyPassphraseError, http.client.HTTPException, sqlite3.Error) as exc:
        parser.exit(1, f"失败：{exc}\n")


if __name__ == "__main__":
    main()

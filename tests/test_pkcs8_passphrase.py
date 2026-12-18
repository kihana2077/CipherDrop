"""验证 PKCS#8 私钥口令加密、原子改密以及桌面控制器启动解锁流程。"""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from src.core.crypto import (
    KeyPassphraseError,
    generate_key_pair,
    is_private_key_encrypted,
    key_fingerprint,
    load_private_key,
    load_public_key,
    reencrypt_private_key,
)


class Pkcs8PassphraseTests(unittest.TestCase):
    def test_generate_and_unlock_encrypted_pkcs8_private_key(self):
        with TemporaryDirectory() as directory:
            key_dir = Path(directory) / "receiver"
            generate_key_pair(key_dir, role="receiver", passphrase="my-strong-pass")
            priv_path = key_dir / "receiver-private.pem"
            pub_path = key_dir / "receiver-public.pem"

            self.assertTrue(is_private_key_encrypted(priv_path))
            self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", priv_path.read_bytes())

            with self.assertRaises(KeyPassphraseError):
                load_private_key(priv_path)
            with self.assertRaises(KeyPassphraseError):
                load_private_key(priv_path, passphrase="wrong-pass")

            unlocked = load_private_key(priv_path, passphrase="my-strong-pass")
            self.assertEqual(key_fingerprint(unlocked.public_key()), key_fingerprint(load_public_key(pub_path)))

    def test_atomic_reencrypt_upgrade_rotate_and_preserve_on_bad_old_pass(self):
        with TemporaryDirectory() as directory:
            key_dir = Path(directory) / "sender"
            generate_key_pair(key_dir, role="sender")
            priv_path = key_dir / "sender-private.pem"
            orig_fp = key_fingerprint(load_private_key(priv_path).public_key())
            self.assertFalse(is_private_key_encrypted(priv_path))

            # 明文升级为加密 PKCS#8
            reencrypt_private_key(priv_path, new_passphrase="pass-v1")
            self.assertTrue(is_private_key_encrypted(priv_path))
            self.assertEqual(key_fingerprint(load_private_key(priv_path, passphrase="pass-v1").public_key()), orig_fp)

            # 旧口令错误时原文件保持完好
            before_bytes = priv_path.read_bytes()
            with self.assertRaises(KeyPassphraseError):
                reencrypt_private_key(priv_path, old_passphrase="wrong", new_passphrase="pass-v2")
            self.assertEqual(priv_path.read_bytes(), before_bytes)

            # 修改口令后再移除口令
            reencrypt_private_key(priv_path, old_passphrase="pass-v1", new_passphrase="pass-v2")
            self.assertEqual(key_fingerprint(load_private_key(priv_path, passphrase="pass-v2").public_key()), orig_fp)
            reencrypt_private_key(priv_path, old_passphrase="pass-v2", new_passphrase=None)
            self.assertFalse(is_private_key_encrypted(priv_path))
            self.assertEqual(key_fingerprint(load_private_key(priv_path).public_key()), orig_fp)

    def test_controller_encrypts_and_requires_unlock_on_restart(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtGui import QGuiApplication
        from src.gui.controller import TransferController

        _app = QGuiApplication.instance() or QGuiApplication(["test"])
        with TemporaryDirectory() as directory:
            data_dir = Path(directory)
            ctrl = TransferController(data_dir, "settings", 18915, 18916, "127.0.0.1")
            try:
                self.assertFalse(ctrl.state["keysEncrypted"])
                self.assertFalse(ctrl.state["keysLocked"])
                ctrl.updateKeyPassphrase("", "secret123", "secret123")
                self.assertTrue(ctrl.state["keysEncrypted"])
                self.assertTrue(is_private_key_encrypted(data_dir / "keys" / "receiver" / "receiver-private.pem"))
                self.assertTrue(is_private_key_encrypted(data_dir / "keys" / "sender" / "sender-private.pem"))
            finally:
                ctrl._discovery.close()

            # 模拟重启：检测到加密私钥后处于锁定态，错口令拒绝，正确口令解锁
            restarted = TransferController(data_dir, "settings", 18915, 18916, "127.0.0.1")
            try:
                self.assertTrue(restarted.state["keysEncrypted"])
                self.assertTrue(restarted.state["keysLocked"])
                restarted.unlockKeys("bad-pass")
                self.assertTrue(restarted.state["keysLocked"])
                self.assertTrue(len(restarted.state["unlockError"]) > 0)
                restarted.unlockKeys("secret123")
                self.assertFalse(restarted.state["keysLocked"])
                self.assertEqual(restarted.state["unlockError"], "")
            finally:
                restarted._discovery.close()

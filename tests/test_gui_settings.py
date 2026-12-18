"""验证桌面设置持久化和可配置接收上限。"""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric import rsa

from src.gui.settings import DesktopSettings
from src.core.crypto import FileSizeError, decrypt_file, encrypt_file


class DesktopSettingsTests(unittest.TestCase):
    def test_settings_round_trip_and_reject_out_of_range_values(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "settings" / "desktop.json"
            settings = DesktopSettings(host="192.168.1.10", pair_timeout=30, idle_timeout=90,
                                       max_receive_mib=2, discovery=False)
            settings.save(path)
            self.assertEqual(DesktopSettings.load(path), settings)
            with self.assertRaises(ValueError):
                DesktopSettings(max_receive_mib=0).save(path)
            self.assertEqual(DesktopSettings.load(path), settings)

    def test_exact_limit_is_accepted_and_a_larger_file_is_rejected(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        source = encrypt_file(b"x" * 20, key.public_key(), filename="demo.txt")
        self.assertEqual(decrypt_file(source, key, max_file_size=20), ("demo.txt", b"x" * 20))
        with self.assertRaises(FileSizeError):
            decrypt_file(source, key, max_file_size=19)

    def test_save_settings_accepts_qml_whole_number_floats_and_rejects_fractions(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtGui import QGuiApplication
        from src.gui.controller import TransferController

        _app = QGuiApplication.instance() or QGuiApplication(["test"])
        with TemporaryDirectory() as directory:
            ctrl = TransferController(Path(directory), "settings", 18765, 18766, "127.0.0.1")
            try:
                ctrl.saveSettings({
                    "host": "127.0.0.1",
                    "name": "测试保存",
                    "port": 18775.0,
                    "pair_port": 18776.0,
                    "discovery": True,
                    "pair_timeout": 120.0,
                    "idle_timeout": 600.0,
                    "max_receive_mib": 5.0,
                })
                self.assertEqual(ctrl.state["settingsStatus"], "设置已保存。")
                self.assertEqual(ctrl.state["settings"]["port"], 18775)
                self.assertEqual(ctrl.state["settings"]["max_receive_mib"], 5)

                ctrl.saveSettings({
                    "host": "127.0.0.1",
                    "name": "非法小数端口",
                    "port": 18775.5,
                    "pair_port": 18776.0,
                    "discovery": True,
                    "pair_timeout": 120.0,
                    "idle_timeout": 600.0,
                    "max_receive_mib": 5.0,
                })
                self.assertIn("文件端口", ctrl.state["settingsStatus"])
            finally:
                ctrl._discovery.close()

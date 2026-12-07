"""启动文件传输桌面端并加载 Material 风格的 QML 界面。"""

import argparse
import sys
from pathlib import Path

from PySide6.QtCore import QStandardPaths, QUrl
from PySide6.QtGui import QGuiApplication
from PySide6.QtQml import QQmlApplicationEngine
from PySide6.QtQuickControls2 import QQuickStyle

from src.gui.controller import TransferController


def main() -> int:
    parser = argparse.ArgumentParser(description="混合加密文件传输桌面端")
    parser.add_argument("--role", choices=("receive", "send", "devices", "settings"), default="receive")
    parser.add_argument("--data-dir", type=Path, help="密钥、收件和历史记录的存放目录")
    parser.add_argument("--host", help="本机监听 IPv4 地址，默认自动选择内网地址")
    parser.add_argument("--port", type=int, help="本机文件传输端口")
    parser.add_argument("--pair-port", type=int, help="本机配对端口")
    args = parser.parse_args()
    if not all(port is None or 1 <= port <= 65535 for port in (args.port, args.pair_port)):
        parser.error("端口必须在 1 到 65535 之间")
    if args.port is not None and args.port == args.pair_port:
        parser.error("文件传输和配对必须使用不同端口")

    app = QGuiApplication([sys.argv[0]])
    app.setOrganizationName("CourseDesign")
    app.setApplicationName("SecureTransfer")
    app.setApplicationDisplayName("CipherDrop · 混合加密安全传输")
    QQuickStyle.setStyle("Material")
    data_dir = args.data_dir or Path(
        QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppDataLocation)
    )

    try:
        controller = TransferController(data_dir, args.role, args.port, args.pair_port, args.host)
    except ValueError as exc:
        parser.error(str(exc))
    engine = QQmlApplicationEngine()
    engine.setInitialProperties({"backend": controller})
    resource_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    engine.load(QUrl.fromLocalFile(str(resource_root / "qml" / "Main.qml")))
    if not engine.rootObjects():
        return 1
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())

"""在 Windows 环境使用 PyInstaller 构建 CipherDrop 独立桌面程序（无需安装 C++ 编译器）。"""

import argparse
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def build_windows(output: Path) -> Path:
    if sys.platform != "win32":
        raise RuntimeError(
            "此脚本必须在 Windows 环境下运行（macOS/Linux 无法直接交叉打包 Windows .exe）。"
            "请将源码目录拷至 Windows 后双击 scripts\\build_windows.bat。"
        )

    target_dir = output / "CipherDrop"
    if target_dir.exists():
        shutil.rmtree(target_dir)

    with TemporaryDirectory(prefix="cipherdrop-win-build-") as tmp:
        work = Path(tmp).resolve()
        dist_dir = work / "dist"
        build_dir = work / "build"
        spec_dir = work / "spec"

        cmd = [
            sys.executable, "-m", "PyInstaller",
            "--noconfirm",
            "--clean",
            "--windowed",
            "--onedir",
            "--name", "CipherDrop",
            "--distpath", str(dist_dir),
            "--workpath", str(build_dir),
            "--specpath", str(spec_dir),
            "--add-data", f"{PROJECT_ROOT / 'qml'};qml",
            "--hidden-import", "PySide6.QtSvg",
            "--hidden-import", "PySide6.QtNetwork",
            "--hidden-import", "PySide6.QtQml",
            "--hidden-import", "PySide6.QtQuick",
            "--hidden-import", "PySide6.QtQuickControls2",
            "--collect-all", "PySide6.QtSvg",
            str(PROJECT_ROOT / "gui_main.py"),
        ]
        print("Running:", " ".join(cmd), flush=True)
        subprocess.run(cmd, cwd=PROJECT_ROOT, check=True)

        built_dir = dist_dir / "CipherDrop"
        exe_path = built_dir / "CipherDrop.exe"
        if not exe_path.is_file():
            raise RuntimeError("PyInstaller 未生成预期的 CipherDrop.exe")
        if not any(built_dir.rglob("Main.qml")):
            raise RuntimeError("打包结果缺少 qml/Main.qml")
        if not any(built_dir.rglob("shield_lock.svg")):
            raise RuntimeError("打包结果缺少 qml/icons SVG 图标")

        output.mkdir(parents=True, exist_ok=True)
        shutil.copytree(built_dir, target_dir)

        zip_base = output / "CipherDrop-windows"
        zip_path = Path(shutil.make_archive(str(zip_base), "zip", root_dir=output, base_dir="CipherDrop"))
        print(f"Windows 可执行程序目录：{target_dir}")
        print(f"Windows 免安装压缩包：{zip_path}")
        return exe_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="构建 CipherDrop Windows 可执行程序")
    parser.add_argument("--output", type=Path, default=PROJECT_ROOT / "artifacts" / "release")
    args = parser.parse_args()
    print(build_windows(args.output.resolve()))

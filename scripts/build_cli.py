"""构建零 Qt 依赖的 CipherDrop 独立命令行单文件可执行程序（macOS 用 Nuitka，Windows 用 PyInstaller）。"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CLI_GUIDE_PATH = PROJECT_ROOT / "docs" / "user_guide" / "cli_guide.md"
BIN_NAME = "cipherdrop-cli.exe" if sys.platform == "win32" else "cipherdrop-cli"


def _build_with_pyinstaller(work: Path) -> Path:
    dist_dir = work / "dist"
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--console",
        "--onefile",
        "--name", "cipherdrop-cli",
        "--distpath", str(dist_dir),
        "--workpath", str(work / "build"),
        "--specpath", str(work / "spec"),
        "--exclude-module", "PySide6",
        "--exclude-module", "shiboken6",
        "--exclude-module", "tkinter",
        "--exclude-module", "unittest",
        "--exclude-module", "pydoc",
        "--exclude-module", "test",
        str(PROJECT_ROOT / "cli_main.py"),
    ]
    print("Running:", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=PROJECT_ROOT, check=True)
    return dist_dir / BIN_NAME


def _build_with_nuitka(work: Path) -> Path:
    out_dir = work / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["NUITKA_CACHE_DIR"] = str(work / "nuitka-cache")
    cmd = [
        sys.executable, "-m", "nuitka",
        "--onefile",
        "--assume-yes-for-downloads",
        "--disable-ccache",
        f"--output-dir={out_dir}",
        f"--output-filename={BIN_NAME}",
        "--nofollow-import-to=PySide6,shiboken6,tkinter,unittest,pydoc,test",
        str(PROJECT_ROOT / "cli_main.py"),
    ]
    if sys.platform == "darwin":
        cmd.append(f"--macos-target-arch={platform.machine()}")
    print("Running:", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=PROJECT_ROOT, env=env, check=True)
    return out_dir / BIN_NAME


def build_cli(output: Path) -> tuple[Path, Path]:
    output.mkdir(parents=True, exist_ok=True)
    target_bin = output / BIN_NAME

    has_pyinstaller = subprocess.run(
        [sys.executable, "-c", "import PyInstaller"], capture_output=True
    ).returncode == 0
    has_nuitka = subprocess.run(
        [sys.executable, "-c", "import nuitka"], capture_output=True
    ).returncode == 0

    with TemporaryDirectory(prefix="cipherdrop-cli-build-") as tmp:
        work = Path(tmp).resolve()
        if sys.platform == "win32" and has_pyinstaller:
            built = _build_with_pyinstaller(work)
        elif has_nuitka:
            built = _build_with_nuitka(work)
        elif has_pyinstaller:
            built = _build_with_pyinstaller(work)
        else:
            raise RuntimeError("请先安装 nuitka 或 pyinstaller 后再构建 CLI 可执行程序")

        if not built.is_file():
            raise RuntimeError(f"未生成预期的 CLI 可执行文件：{built}")

        shutil.copy2(built, target_bin)
        if sys.platform != "win32":
            target_bin.chmod(0o755)

    # 打包发布压缩包（含独立二进制 + CLI 使用说明）
    plat_tag = "windows" if sys.platform == "win32" else f"macos-{platform.machine()}"
    zip_path = output / f"CipherDrop-cli-{plat_tag}.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(target_bin, arcname=f"CipherDrop-cli/{BIN_NAME}")
        if CLI_GUIDE_PATH.is_file():
            zf.write(CLI_GUIDE_PATH, arcname="CipherDrop-cli/CLI_USAGE.md")

    bin_mb = target_bin.stat().st_size / (1024 * 1024)
    zip_mb = zip_path.stat().st_size / (1024 * 1024)
    print(f"CLI 可执行程序：{target_bin} ({bin_mb:.2f} MiB)")
    print(f"CLI 分发压缩包：{zip_path} ({zip_mb:.2f} MiB)")
    return target_bin, zip_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="构建零 Qt 依赖的 CipherDrop 独立 CLI 可执行程序")
    parser.add_argument("--output", type=Path, default=PROJECT_ROOT / "artifacts" / "release")
    args = parser.parse_args()
    build_cli(args.output.resolve())

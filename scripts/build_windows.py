"""在 Windows 环境使用 PyInstaller 构建 CipherDrop 独立桌面程序（无需安装 C++ 编译器）。"""

import argparse
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


PROJECT_ROOT = Path(__file__).resolve().parents[1]

UNUSED_QML_PATHS = (
    "QtTest",
    "QtQuick/Controls/FluentWinUI3",
    "QtQuick/Controls/iOS",
    "QtQuick/Controls/macOS",
    "QtQuick/Controls/Imagine",
    "QtQuick/Controls/Fusion",
    "QtQuick/Controls/Universal",
    "QtQuick/Controls/designer",
    "QtQuick/NativeStyle",
    "QtQuick/VirtualKeyboard",
    "QtQuick/Particles",
    "QtQuick/Shapes",
    "QtQuick/Effects",
    "QtQuick/Timeline",
    "QtQuick/VectorImage",
    "QtQuick/Pdf",
    "QtQuick/tooling",
    "QtQuick/LocalStorage",
)
UNUSED_DLL_PREFIXES = (
    "Qt6QuickControls2Imagine",
    "Qt6QuickControls2Fusion",
    "Qt6QuickControls2Universal",
    "Qt6QuickControls2FluentWinUI3",
    "Qt6QuickControls2Windows",
    "Qt6QuickParticles",
    "Qt6QuickShapes",
    "Qt6QuickEffects",
    "Qt6QuickTimeline",
    "Qt6QuickTest",
    "Qt6Test",
    "Qt6Widgets",
    "Qt6Sql",
    "Qt6Pdf",
    "Qt6PrintSupport",
    "Qt6Designer",
    "Qt6Help",
    "Qt6Charts",
    "Qt6Multimedia",
    "Qt6WebEngine",
    "Qt6Positioning",
    "Qt6Sensors",
    "Qt6SerialPort",
    "Qt6Bluetooth",
    "Qt6Nfc",
    "Qt6RemoteObjects",
    "Qt6Scxml",
    "Qt6StateMachine",
    "Qt6WebChannel",
    "Qt6WebSockets",
    "Qt63D",
    "opengl32sw",
)
UNUSED_PYD_PREFIXES = (
    "QtWidgets",
    "QtOpenGLWidgets",
    "QtTest",
    "QtSql",
    "QtPrintSupport",
    "QtPdf",
    "QtDesigner",
    "QtHelp",
)
EXCLUDED_MODULES = (
    "PySide6.QtWidgets",
    "PySide6.QtOpenGLWidgets",
    "PySide6.QtTest",
    "PySide6.QtSql",
    "PySide6.QtPrintSupport",
    "PySide6.QtPdf",
    "PySide6.QtMultimedia",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtCharts",
    "PySide6.QtDesigner",
    "PySide6.QtHelp",
    "tkinter",
    "unittest",
    "pydoc",
    "test",
)


def prune_windows_runtime(built_dir: Path) -> None:
    """裁剪 PyInstaller 打包目录中未使用的 Qt 皮肤、翻译、测试模块与冗余 DLL，大幅减小分发体积。"""
    internal = built_dir / "_internal"
    search_root = internal if internal.is_dir() else built_dir
    pyside_dir = search_root / "PySide6"

    if pyside_dir.is_dir():
        # 1. 裁剪多余 QML 主题和开发元数据
        for qml_root in (pyside_dir / "qml", pyside_dir / "Qt" / "qml"):
            if not qml_root.is_dir():
                continue
            for rel in UNUSED_QML_PATHS:
                p = qml_root / rel
                if p.is_dir():
                    shutil.rmtree(p)
                elif p.exists():
                    p.unlink()
            for meta in qml_root.rglob("*.qmltypes"):
                meta.unlink()

        # 2. 裁剪翻译文件与未用插件（保留 qwindows / qsvgicon / qsvg）
        for trans in (pyside_dir / "translations", pyside_dir / "Qt" / "translations"):
            if trans.is_dir():
                shutil.rmtree(trans)
        for plugins_root in (pyside_dir / "plugins", pyside_dir / "Qt" / "plugins"):
            if not plugins_root.is_dir():
                continue
            for unused_plug in ("styles", "tls", "sqldrivers", "generic", "networkinformation", "platforminputcontexts", "position", "multimedia", "webview"):
                p = plugins_root / unused_plug
                if p.is_dir():
                    shutil.rmtree(p)
            img_dir = plugins_root / "imageformats"
            if img_dir.is_dir():
                for f in img_dir.iterdir():
                    if f.name.lower() != "qsvg.dll":
                        f.unlink()
            plat_dir = plugins_root / "platforms"
            if plat_dir.is_dir():
                for f in plat_dir.iterdir():
                    if f.name.lower() not in {"qwindows.dll", "qoffscreen.dll"}:
                        f.unlink()

        # 3. 清理未用 Python 绑定 .pyd
        for pyd in pyside_dir.glob("*.pyd"):
            if any(pyd.name.startswith(prefix) for prefix in UNUSED_PYD_PREFIXES):
                pyd.unlink()

    # 4. 清理未用 Qt6 C++ DLL 及软件渲染器
    for dll in search_root.rglob("*.dll"):
        if any(dll.name.startswith(prefix) for prefix in UNUSED_DLL_PREFIXES):
            dll.unlink(missing_ok=True)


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

        import PySide6
        pyside_root = Path(PySide6.__file__).parent
        add_binaries: list[str] = []
        for rel_plugin in (
            "plugins/iconengines/qsvgicon.dll",
            "plugins/imageformats/qsvg.dll",
        ):
            for candidate in (Path(rel_plugin), Path("Qt") / rel_plugin):
                src_dll = pyside_root / candidate
                if src_dll.is_file():
                    dest_dir = str(Path("PySide6") / candidate.parent)
                    add_binaries.extend(["--add-binary", f"{src_dll};{dest_dir}"])
                    break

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
            *add_binaries,
        ]
        for mod in EXCLUDED_MODULES:
            cmd.extend(["--exclude-module", mod])
        cmd.append(str(PROJECT_ROOT / "gui_main.py"))

        print("Running:", " ".join(cmd), flush=True)
        subprocess.run(cmd, cwd=PROJECT_ROOT, check=True)

        built_dir = dist_dir / "CipherDrop"
        prune_windows_runtime(built_dir)

        exe_path = built_dir / "CipherDrop.exe"
        if not exe_path.is_file():
            raise RuntimeError("PyInstaller 未生成预期的 CipherDrop.exe")
        if not any(built_dir.rglob("Main.qml")):
            raise RuntimeError("打包结果缺少 qml/Main.qml")
        if not any(built_dir.rglob("shield_lock.svg")):
            raise RuntimeError("打包结果缺少 qml/icons SVG 图标")
        if not any(built_dir.rglob("qsvgicon.dll")):
            raise RuntimeError("打包结果缺少 qsvgicon.dll（SVG 图标引擎）")
        if not any(built_dir.rglob("qsvg.dll")):
            raise RuntimeError("打包结果缺少 qsvg.dll（SVG 图像插件）")

        output.mkdir(parents=True, exist_ok=True)
        shutil.copytree(built_dir, target_dir)

        total_mb = sum(p.stat().st_size for p in target_dir.rglob("*") if p.is_file()) / (1024 * 1024)
        zip_base = output / "CipherDrop-windows"
        zip_path = Path(shutil.make_archive(str(zip_base), "zip", root_dir=output, base_dir="CipherDrop"))
        zip_mb = zip_path.stat().st_size / (1024 * 1024)
        print(f"Windows 可执行程序目录：{target_dir} ({total_mb:.1f} MiB)")
        print(f"Windows 免安装压缩包：{zip_path} ({zip_mb:.1f} MiB)")
        return exe_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="构建 CipherDrop Windows 可执行程序")
    parser.add_argument("--output", type=Path, default=PROJECT_ROOT / "artifacts" / "release")
    args = parser.parse_args()
    print(build_windows(args.output.resolve()))

"""用 Qt 官方部署工具在干净目录构建 macOS 应用包。"""

import argparse
import configparser
import os
import platform
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import PySide6
import shiboken6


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
KEEP_IMAGEFORMATS = {"libqsvg.dylib"}
KEEP_PLATFORMS = {"libqcocoa.dylib", "libqoffscreen.dylib"}


def prune_qt_runtime(qt_dir: Path) -> None:
    """仅保留 Material/Basic/Dialogs/Layouts/Svg/Cocoa 所需运行时，剔除冗余皮肤、插件与开发元数据。"""
    qml_dir = qt_dir / "qml"
    for rel in UNUSED_QML_PATHS:
        target = qml_dir / rel
        if target.is_dir():
            shutil.rmtree(target)
        elif target.exists():
            target.unlink()
    for meta in qml_dir.rglob("*.qmltypes"):
        meta.unlink()

    plugins_dir = qt_dir / "plugins"
    for folder, keep in (("imageformats", KEEP_IMAGEFORMATS), ("platforms", KEEP_PLATFORMS)):
        sub = plugins_dir / folder
        if sub.is_dir():
            for item in sub.iterdir():
                if item.name not in keep:
                    item.unlink()
    for unused_dir in ("styles", "tls", "translations"):
        p = plugins_dir / unused_dir
        if p.is_dir():
            shutil.rmtree(p)
    translations_dir = qt_dir / "translations"
    if translations_dir.is_dir():
        shutil.rmtree(translations_dir)


def unavailable_plugins(qt_dir: Path) -> list[Path]:
    """找出 Essentials 中引用了 Addons 框架的可选插件。"""
    plugins = (*qt_dir.joinpath("qml").rglob("*.dylib"),
               *qt_dir.joinpath("plugins").rglob("*.dylib"))
    unavailable = set()
    for plugin in plugins:
        links = subprocess.check_output(["/usr/bin/otool", "-L", plugin], text=True)
        for line in links.splitlines():
            if line.startswith("\t@rpath/Qt") and ".framework/" in line:
                framework = line.split()[0].removeprefix("@rpath/")
                if not (qt_dir / "lib" / framework).exists():
                    unavailable.add(plugin)
    return sorted(unavailable)


def build(output: Path) -> Path:
    deploy = Path(sys.executable).with_name("pyside6-deploy")
    if not deploy.is_file():
        raise FileNotFoundError("请在安装了 requirements-gui.txt 的虚拟环境中运行")
    target = output / "CipherDrop.app"
    if target.exists():
        raise FileExistsError(f"应用包已存在，请用 --output 指定另一目录（{target}）")

    # 部署工具会递归复制项目数据，只把程序和 QML 放入构建目录。
    with TemporaryDirectory(prefix="cipherdrop-build-") as tmp:
        workspace = Path(tmp).resolve()
        project = workspace / "project"
        bundles = workspace / "bundles"
        runtime = workspace / "runtime"
        project.mkdir()
        bundles.mkdir()
        shutil.copy2(PROJECT_ROOT / "gui_main.py", project)
        shutil.copytree(PROJECT_ROOT / "qml", project / "qml")
        shutil.copytree(PROJECT_ROOT / "src", project / "src",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

        # 在独立副本里清理可选插件，避免部署工具扫描它们缺失的框架。
        for package in (PySide6, shiboken6):
            shutil.copytree(Path(package.__file__).parent, runtime / package.__name__, symlinks=True,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        qt_dir = runtime / "PySide6" / "Qt"
        prune_qt_runtime(qt_dir)
        for plugin in unavailable_plugins(qt_dir):
            plugin.unlink()
        env = os.environ.copy()
        env["PATH"] = os.pathsep.join((str(deploy.parent), env.get("PATH", "")))
        env["PYTHONPATH"] = str(runtime)
        env["NUITKA_CACHE_DIR"] = str(workspace / "nuitka-cache")
        for variable, binary in (("CC", "clang"), ("CXX", "clang++")):
            env[variable] = subprocess.check_output(
                ["/usr/bin/xcrun", "--find", binary], text=True,
            ).strip()
        sdk = subprocess.check_output(
            ["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True,
        ).strip()
        env["SDKROOT"] = sdk
        for variable in ("CCFLAGS", "LDFLAGS"):
            env[variable] = f"{env.get(variable, '')} -isysroot {sdk}".strip()
        spec_path = project / "pysidedeploy.spec"
        subprocess.run(
            [deploy, "gui_main.py", "--init", "--force", "--name", "CipherDrop",
             "--mode", "standalone"],
            cwd=project, env=env, check=True,
        )
        config = configparser.ConfigParser()
        config.read(spec_path)
        config["app"]["exec_directory"] = str(bundles)
        config["qt"]["qml_files"] = "qml/Main.qml"
        # 仅保留运行 QML + Material + SVG 必需的桌面插件（不打包 Widgets 样式和 Qt TLS 插件）。
        plugins_dir = qt_dir / "plugins"
        desktop_plugins = ("platforms", "imageformats", "iconengines")
        config["qt"]["plugins"] = ",".join(
            name for name in desktop_plugins if (plugins_dir / name).is_dir()
        )
        config["nuitka"]["macos.permissions"] = "NSLocalNetworkUsageDescription:用于发现同一内网中的接收端并传输文件"
        config["nuitka"]["extra_args"] += (
            " --macos-app-name=CipherDrop --disable-ccache"
            f" --macos-target-arch={platform.machine()}"
            " --noinclude-qt-plugins=platforminputcontexts,tls,styles"
            " --nofollow-import-to=PySide6.QtWidgets,PySide6.QtOpenGLWidgets,PySide6.QtTest,PySide6.QtSql,PySide6.QtPrintSupport"
            " --include-module=PySide6.QtSvg"
            " --include-data-dir=qml/icons=qml/icons"
        )
        with spec_path.open("w") as spec_file:
            config.write(spec_file)
        # 此版本的部署工具在某些构建异常后仍返回 0，需要同时检查日志。
        with subprocess.Popen(
            [deploy, "gui_main.py", "--force", "--verbose"], cwd=project, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        ) as process:
            failed = False
            for line in process.stdout:
                print(line, end="", flush=True)
                failed |= "[DEPLOY] Exception occurred" in line
            if process.wait() or failed:
                raise RuntimeError("Qt 部署失败，详情见上方构建日志")
        applications = list(bundles.glob("*.app"))
        if len(applications) != 1:
            raise RuntimeError("Qt 部署未生成预期的 macOS 应用包")
        contents = applications[0] / "Contents"
        info = contents / "Info.plist"
        if not info.is_file():
            raise RuntimeError("Qt 部署未生成完整的应用包")
        executable = contents / "MacOS" / plistlib.loads(info.read_bytes())["CFBundleExecutable"]
        if not executable.is_file() or not os.access(executable, os.X_OK):
            raise RuntimeError("Qt 部署未生成可运行的程序")
        if not any(contents.rglob("Main.qml")):
            raise RuntimeError("应用包缺少 QML 界面")
        if not any(contents.rglob("shield_lock.svg")):
            raise RuntimeError("应用包缺少 SVG 图标资源")
        output.mkdir(parents=True, exist_ok=True)
        shutil.copytree(applications[0], target, symlinks=True)
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="构建加密文件传输 macOS 应用")
    parser.add_argument("--output", type=Path, default=PROJECT_ROOT / "artifacts" / "release")
    args = parser.parse_args()
    print(build(args.output.resolve()))

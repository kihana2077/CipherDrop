@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0\.."

echo ==================================================
echo   CipherDrop - Windows 一键构建脚本 (PyInstaller)
echo ==================================================

where python >nul 2>nul
if errorlevel 1 (
    echo [错误] 未检测到 Python，请先安装 Python 3.10+ 并勾选 Add Python to PATH。
    pause
    exit /b 1
)

if not exist ".venv-win\Scripts\python.exe" (
    echo [1/3] 正在创建独立虚拟环境 .venv-win ...
    python -m venv .venv-win
    if errorlevel 1 (
        echo [错误] 创建虚拟环境失败。
        pause
        exit /b 1
    )
)

echo [2/3] 正在安装依赖与 PyInstaller ...
.venv-win\Scripts\python.exe -m pip install --upgrade pip
.venv-win\Scripts\python.exe -m pip install -r requirements-gui.txt pyinstaller
if errorlevel 1 (
    echo [错误] 依赖安装失败，请检查网络连接或 pip 镜像源。
    pause
    exit /b 1
)

echo [3/3] 正在打包 CipherDrop.exe ...
.venv-win\Scripts\python.exe scripts\build_windows.py
if errorlevel 1 (
    echo [错误] 打包失败，请查看上方日志。
    pause
    exit /b 1
)

echo.
echo [完成] 请运行 artifacts\release\CipherDrop\CipherDrop.exe
echo [提示] 首次运行时请在 Windows 防火墙弹窗中允许「专用网络」访问（用于 UDP 239.24.13.30:8767 组播与 TCP 收发）。
pause

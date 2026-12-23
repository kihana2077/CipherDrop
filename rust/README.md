# CipherDrop Rust 0.3

Windows x64 局域网批量传输预览版。使用 Slint 软件渲染、标准库后台线程和静态 OpenSSL。桌面应用与命令行共用 src/lib.rs。每次配对使用新的 RSA 密钥，退出后不保存身份或会话。

## 使用

1. 接收方运行 本地构建的 target/release/cipherdrop.exe，切换到接收文件，选择局域网地址和保存目录，点击开始接收。
2. 发送方点击发现设备，或直接输入对方的 IPv4。在发送页可从资源管理器拖入多个文件，也可点击选择，也可继续添加或移除，确认队列后点击配对并发送。点击算法名称可在 AES-256-GCM 与 ChaCha20-Poly1305 之间切换。
3. 在两台设备上核对六位码，完全一致后双方再确认。接收目录中如果已有同名文件，新文件带请求编号前缀。每批最多 100 个文件，合计不超过 1 GiB，每个文件不超过 100 MiB。每个文件单独校验并保存。
4. 本机测试可启动两个窗口，接收地址和发送目标都选用 127.0.0.1。回环地址不参与组播。

局域网使用 TCP 8766 配对、TCP 8765 传输和 UDP 8767 发现。仅在可信私有网络使用。发现按选择的网卡发送，传输连接由系统路由。跨机连接需要相应端口可达。组播只公布服务标识、随机编号、固定名称与端口，设备发现结果不代表身份验证。

## 队列和偏好设置

收到回执的文件会在任务结束后从发送队列移除。中途取消或失败后，重新配对即可发送其余项目。回执丢失时，对方可能已经保存文件，请先核对再重发。已完成列表只显示最近一次任务，在下一批开始时清空。在设置页可切换明暗主题、选择发送算法、更改接收目录和管理本机传输历史。正常退出时将偏好保存到 %LOCALAPPDATA%/CipherDrop-Rust/settings.json，队列和配对码不写入该文件。

拖放只在发送页空闲时生效。重复路径会跳过，遇到文件夹或超限时保留原队列。松开鼠标只会添加文件，确认配对后才开始传输。

## 本机传输历史

桌面端默认关闭历史，升级自 v0.2 时沿用原有偏好。开启后，在 %LOCALAPPDATA%/CipherDrop-Rust/history.json 明文保存最近 100 条成功记录，包含本地完成时间、方向、文件名和大小。只记录当前机器上的文件名，不保存完整文件路径、对方 IP 或密钥。命令行不写入历史。关闭开关会停止新增记录，已有记录可在传输历史页二次确认后清空，磁盘上的收发文件会保留。

## 构建和验证

需要 Rust stable MSVC、Visual Studio C++ 构建工具、Windows SDK、Strawberry Perl。运行 .\build.ps1 或 cargo build --locked --release 和 cargo test --locked --release。首次构建会从源码编译 OpenSSL。运行时无需 Rust、Perl、Python、Qt 或 WebView。

命令行示例

```powershell
.\target\release\drop-cli.exe receive 127.0.0.1 .\
.\target\release\drop-cli.exe send 127.0.0.1 .\README.md .\Cargo.toml --chacha
```

两端各自输入核对后的六位码。省略 --chacha 默认使用 AES。跨语言测试执行 python -B interop.py，需要仓库根目录的 Python 源码、Python cryptography 和空闲的本机 8765、8766 端口。所有测试文件保存在临时目录。

## 兼容范围

实现配对 v2 和 /transfer/stream v5。与 Python 版互传时使用标准端口与临时配对，不选预先固定的公钥。每批传输后使用签名的 /session/close v4 关闭会话。如对方没有发送关闭请求，最后一个文件接收后等待 15 秒断开。与 0.1 版 Rust 接收端通信时请只发一个文件。暂不支持旧版单包接口、长期密钥和 Python 版 SQLite 历史导入。传输回执沿用原版普通 HTTP 格式，未增加接收端签名。
Windows 构建依赖系统 VCRUNTIME140.dll。如系统缺失，需要 Microsoft Visual C++ x64 运行库。

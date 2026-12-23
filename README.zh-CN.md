<h1 align="center"><img src="qml/icons/shield_lock.svg" width="32" height="32" alt=""> CipherDrop</h1>

<p align="center"><strong>轻量、点对点的端到端混合加密局域网文件传输工具。</strong></p>
<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

[Windows Rust v0.5](rust/README.md) 支持大文件、暂停、断点续传与可信设备重连。与下方 Python 版互传时，请关闭续传并选择临时模式。

## 特性

- **开箱即用** — 通过局域网组播自动发现附近设备，核对六位配对码即可直连传文件，无需账号或中心服务器。
- **端到端加密** — 支持 AES-256-GCM 与 ChaCha20-Poly1305 认证加密，单次传输独立生成主密钥并用 RSA-2048-OAEP 封装，原文件名与正文同步保护。
- **防中间人配对** — 基于 X25519 临时密钥协商与 SHA-256 承诺机制派生六位核对码，建立内存临时会话，同时支持离线公钥指纹核验。
- **分块流式传输** — 按 1 MiB 分块逐帧加密校验并写入临时文件，全部通过后原子落盘，降低大文件内存占用并防止乱序与截断。
- **验签与防重放** — 使用 RSA-PSS 签名绑定请求来源，配合时间窗口与 SQLite 幂等去重区分网络重试与重放冲突。
- **本地优先与跨平台** — 私钥与收件记录仅保存在本机，支持可选 PKCS#8 口令加密；提供 macOS 与 Windows 桌面端及命令行工具。

## 技术栈

| 模块 | 技术 |
| --- | --- |
| 核心 | Python 3.12 |
| 加密 | AES-256-GCM、ChaCha20-Poly1305、RSA-2048（OAEP / PSS）、X25519、HKDF-SHA256 |
| 网络 | HTTP/1.1 二进制流式传输、TCP 配对、RFC 2365 IPv4 组播 |
| 存储 | SQLite、PKCS#8 PEM |
| 界面 | Qt 6 Quick / QML（PySide6 Material Design 3）、CLI |

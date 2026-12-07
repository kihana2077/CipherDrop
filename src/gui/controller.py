"""连接 QML 与配对、发送、接收模块，网络操作在后台线程执行。"""

import http.client
import sqlite3
import time
from dataclasses import asdict, replace
from pathlib import Path
from threading import Event, Thread

from cryptography.hazmat.primitives import serialization
from PySide6.QtCore import QObject, Property, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices, QGuiApplication

from .settings import MAX_RECEIVE_MIB, MIB, DesktopSettings
from ..transport.discovery import DISCOVERY_PORT, MULTICAST_GROUP, LanDiscovery, is_local_target, local_addresses
from ..core.trust import SessionTrust
from ..transport.client import TransferRejected, close_session, prepare_file_stream, submit_file_stream
from ..core.crypto import (
    FILE_CIPHER_LABELS,
    FileCipher,
    KeyPassphraseError,
    generate_key_pair,
    is_private_key_encrypted,
    key_fingerprint,
    load_private_key,
    load_public_key,
    reencrypt_private_key,
)
from ..core.history import TransferHistory
from ..core.pairing import pair_receiver, pair_sender
from ..transport.server import create_server


def _format_size(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.2f} MiB"


class TransferController(QObject):
    stateChanged = Signal()
    closeReady = Signal()
    _updated = Signal(object)

    def __init__(
        self, data_dir: Path, role: str, port: int | None, pair_port: int | None, host: str | None = None,
    ) -> None:
        super().__init__()
        if role not in {"receive", "devices", "send", "settings"}:
            role = "receive"
        self._data_dir = data_dir
        self._receiver_keys = data_dir / "keys" / "receiver"
        self._sender_keys = data_dir / "keys" / "sender"
        self._received = data_dir / "received"
        self._receiver_public_key = self._receiver_keys / "receiver-public.pem"
        self._sender_private_key = self._sender_keys / "sender-private.pem"
        self._settings_path = data_dir / "settings" / "desktop.json"
        self._addresses = local_addresses()
        settings_message = ""
        try:
            settings = DesktopSettings.load(self._settings_path)
        except (OSError, ValueError, TypeError):
            settings = DesktopSettings()
            settings_message = "配置无法读取，已恢复默认值。"
        listen = host or settings.host
        if listen not in {address.address for address in self._addresses}:
            if host:
                raise ValueError("指定地址不属于本机的可用内网网卡")
            listen = self._addresses[0].address
        self._settings = replace(
            settings, host=listen, port=port or settings.port, pair_port=pair_port or settings.pair_port,
        )
        self._settings.validate()
        self._target = (listen, self._settings.port, self._settings.pair_port)
        self._custom_receiver_key = None
        self._workers: list[Thread] = []
        self._receiver_cancel = Event()
        self._sender_cancel = Event()
        self._receiver_decision = Event()
        self._sender_decision = Event()
        self._approved = False
        self._sender_approved = False
        self._receiver_paused = False
        self._server = None
        self._server_thread = None
        self._trust = None
        self._history = None
        self._session = None
        self._session_receiver_key = None
        self._last_request = None
        self._closing = False
        self._toast_seq = 0
        self._settings_rev = 1
        self._key_passphrase: str | None = None
        keys_encrypted = (
            is_private_key_encrypted(self._receiver_keys / "receiver-private.pem")
            or is_private_key_encrypted(self._sender_private_key)
        )
        self._state = {
            "role": role,
            "settings": asdict(self._settings),
            "settingsRevision": self._settings_rev,
            "settingsStatus": settings_message,
            "keysEncrypted": keys_encrypted,
            "keysLocked": keys_encrypted,
            "unlockError": "",
            "keySecurityStatus": "",
            "addresses": [asdict(address) | {"network": str(address.network)} for address in self._addresses],
            "targetHost": "",
            "targetPort": self._settings.port,
            "targetPairPort": self._settings.pair_port,
            "targetSelected": False,
            "targetLocal": False,
            "targetName": "",
            "targetPairingReady": False,
            "targetError": "",
            "targetFingerprint": "",
            "hasPinnedKey": False,
            "receiverFingerprint": "",
            "keyExportStatus": "",
            "maxReceiveMiB": MAX_RECEIVE_MIB,
            "discoveryGroup": MULTICAST_GROUP,
            "discoveryPort": DISCOVERY_PORT,
            "discoveryActive": False,
            "discoveries": [],
            "discoveryStatus": "",
            "receiverRunning": False,
            "receiverBusy": False,
            "receiverPairing": False,
            "receiverCode": "",
            "canApprove": False,
            "pairWindow": False,
            "receiverStatus": "正在准备接收服务…",
            "senderBusy": False,
            "senderPairing": False,
            "senderCanApprove": False,
            "senderConnected": False,
            "senderCode": "",
            "senderStatus": "选择局域网设备或手动输入地址后即可发起配对。",
            "fileCipher": FileCipher.AES_256_GCM.value,
            "fileCiphers": [{"id": cipher.value, "label": label} for cipher, label in FILE_CIPHER_LABELS.items()],
            "fileName": "",
            "filePath": "",
            "fileSize": "",
            "sendProgress": 0.0,
            "sendProgressText": "",
            "transferId": "",
            "canRetry": False,
            "lastSendFailed": False,
            "inbox": self._recent_inbox(),
            "receivedDir": str(self._received),
            "toastMessage": "",
            "toastTone": "info",
            "toastSeq": 0,
            "closing": False,
            "canClose": False,
        }
        self._updated.connect(self._apply_updates)
        self._discovery = LanDiscovery(self)
        self._discovery.changed.connect(self._discovery_changed)
        self._configure_discovery()
        if role == "receive" and not keys_encrypted:
            QTimer.singleShot(0, self.startReceiver)
        elif keys_encrypted:
            self._state["receiverStatus"] = "本机私钥已加密保护，请先输入口令解锁。"

    @Property("QVariantMap", notify=stateChanged)
    def state(self):
        return self._state

    def _toast_fields(self, message: str, tone: str = "info") -> dict:
        self._toast_seq += 1
        return {"toastMessage": message, "toastTone": tone, "toastSeq": self._toast_seq}

    @Slot(object)
    def _apply_updates(self, updates) -> None:
        if "receipt" in updates:
            receipt = updates.pop("receipt")
            current = self._state["inbox"]
            updates["inbox"] = [receipt, *current][:8]
        if "toast" in updates:
            msg, tone = updates.pop("toast")
            updates.update(self._toast_fields(msg, tone))
        self._state.update(updates)
        if {"receiverRunning", "pairWindow"} & updates.keys():
            self._sync_offer()
        self.stateChanged.emit()
        if updates.get("canClose"):
            self.closeReady.emit()

    def _post(self, **updates) -> None:
        self._updated.emit(updates)

    def _run(self, work) -> None:
        self._workers = [thread for thread in self._workers if thread.is_alive()]
        worker = Thread(target=work, daemon=True)
        self._workers.append(worker)
        worker.start()

    def _recent_inbox(self) -> list[dict]:
        try:
            files = [
                file for folder in self._received.iterdir() if folder.is_dir()
                for file in folder.iterdir() if file.is_file()
            ]
            files.sort(key=lambda file: file.stat().st_mtime, reverse=True)
            return [
                {
                    "name": file.name,
                    "id": file.parent.name,
                    "size": _format_size(file.stat().st_size),
                    "time": time.strftime("%H:%M", time.localtime(file.stat().st_mtime)),
                }
                for file in files[:8]
            ]
        except OSError:
            return []

    @Slot(str)
    def setRole(self, role: str) -> None:
        if role in {"receive", "devices", "send", "settings"} and role != self._state["role"]:
            self._apply_updates({"role": role})
            if role == "devices":
                self._discovery.probe()
            elif role == "receive" and not self._receiver_paused and self._server is None and not self._state["keysLocked"]:
                self.startReceiver()

    @Slot()
    def refreshDiscovery(self) -> None:
        if self._closing:
            return
        if not self._settings.discovery:
            self._apply_updates(self._toast_fields(self._discovery.status, "info"))
            return
        self._discovery.probe()
        self._apply_updates(self._toast_fields("已发送组播探测，正在刷新附近设备", "info"))

    @Slot(str, str)
    def copyText(self, text: str, label: str = "内容") -> None:
        if not text:
            return
        clipboard = QGuiApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(text)
        self._apply_updates(self._toast_fields(f"已复制{label}", "success"))

    def _discovery_changed(self) -> None:
        entries = self._discovery.entries()
        updates = {
            "discoveries": entries,
            "discoveryStatus": self._discovery.status,
            "discoveryActive": self._settings.discovery,
        }
        if self._state["targetSelected"] and not self._state["targetLocal"]:
            matched = next(
                (entry for entry in entries
                 if (entry["host"], entry["port"], entry["pairPort"]) == self._target),
                None,
            )
            updates["targetPairingReady"] = bool(matched and matched["pairing"])
            if matched is not None:
                updates["targetName"] = matched["name"]
        self._apply_updates(updates)

    def _configure_discovery(self) -> None:
        address = next(entry for entry in self._addresses if entry.address == self._settings.host)
        self._discovery.configure(address, self._settings.discovery)
        self._sync_offer()

    def _sync_offer(self) -> None:
        """只要接收服务处于运行状态，无论停留在哪个页面都持续在内网通告在线状态。"""
        active = self._state["receiverRunning"] and not self._closing
        self._discovery.advertise(
            self._settings.name if active else None,
            self._settings.port,
            self._settings.pair_port,
            self._state["pairWindow"],
        )

    @Slot("QVariantMap")
    def saveSettings(self, values) -> None:
        if self._closing or self._state["senderBusy"] or self._state["receiverBusy"]:
            return
        try:
            normalized = dict(values)
            # QML JS parseInt() 传入 QVariantMap 时会被 Qt 装箱为 float，整值浮点数转为 int。
            for field in ("port", "pair_port", "pair_timeout", "idle_timeout", "max_receive_mib"):
                raw = normalized.get(field)
                if type(raw) is float and raw.is_integer():
                    normalized[field] = int(raw)
            settings = DesktopSettings(**normalized)
            settings.validate()
            if settings.host not in {address.address for address in self._addresses}:
                raise ValueError("请选择本机可用的监听地址")
            settings.save(self._settings_path)
        except (OSError, TypeError, ValueError) as exc:
            self._apply_updates({"settingsStatus": str(exc), **self._toast_fields(str(exc), "error")})
            return

        previous = self._settings
        self._settings = settings
        self._settings_rev += 1
        updates = {
            "settings": asdict(settings),
            "settingsRevision": self._settings_rev,
            "settingsStatus": "设置已保存。",
            **self._toast_fields("设置已保存", "success"),
        }
        if not self._state["targetSelected"]:
            updates["targetPort"] = settings.port
            updates["targetPairPort"] = settings.pair_port
        self._apply_updates(updates)
        self._configure_discovery()
        listener_fields = ("host", "port", "idle_timeout", "max_receive_mib")
        if self._server is not None and any(getattr(previous, key) != getattr(settings, key) for key in listener_fields):
            self._stop_receiver(restart=True)

    @Slot(str, int, int)
    def selectDevice(self, host: str, port: int, pair_port: int) -> None:
        if self._state["senderBusy"] or self._session is not None or self._closing:
            return
        host = host.strip()
        if not is_local_target(host) or not all(1 <= n <= 65535 for n in (port, pair_port)) or port == pair_port:
            self._apply_updates({"targetError": "请输入有效的内网 IPv4 地址和两个不同的端口。"})
            return
        self._target = (host, port, pair_port)
        selected = next(
            (entry for entry in self._state["discoveries"]
             if (entry["host"], entry["port"], entry["pairPort"]) == self._target),
            None,
        )
        settings = self._settings
        local = self._target == (settings.host, settings.port, settings.pair_port)
        self._custom_receiver_key = None
        pairing_ready = bool(self._state["pairWindow"]) if local else bool(selected and selected["pairing"])
        self._apply_updates({
            "role": "devices",
            "targetSelected": True,
            "targetLocal": local,
            "targetError": "",
            "targetHost": host,
            "targetPort": port,
            "targetPairPort": pair_port,
            "targetName": "本机接收端" if local else (selected["name"] if selected else host),
            "targetPairingReady": pairing_ready,
            "targetFingerprint": self._state["receiverFingerprint"] if local else "",
            "hasPinnedKey": bool(local and self._state["receiverFingerprint"]),
            "senderStatus": "确认接收端已开放配对窗口后，点击下方按钮发起六位码配对。",
        })

    @Slot()
    def clearTarget(self) -> None:
        if self._state["senderBusy"] or self._session is not None or self._closing:
            return
        self._custom_receiver_key = None
        self._apply_updates({
            "targetSelected": False,
            "targetFingerprint": "",
            "hasPinnedKey": False,
            "targetPairingReady": False,
            "transferId": "",
            "canRetry": False,
            "lastSendFailed": False,
        })

    @Slot(QUrl)
    def selectReceiverKey(self, url: QUrl) -> None:
        if not url.isLocalFile() or not self._state["targetSelected"] or self._state["senderBusy"] or self._session is not None:
            return
        path = Path(url.toLocalFile())
        try:
            key = load_public_key(path)
        except (OSError, ValueError) as exc:
            self._apply_updates({"senderStatus": str(exc), **self._toast_fields(str(exc), "error")})
            return
        self._custom_receiver_key = key
        self._apply_updates({
            "targetFingerprint": key_fingerprint(key),
            "hasPinnedKey": True,
            "senderStatus": "已固定接收方公钥，发起配对时将自动校对公钥指纹。",
            **self._toast_fields("已导入接收方公钥", "success"),
        })

    @Slot()
    def clearPinnedKey(self) -> None:
        if self._state["senderBusy"] or self._session is not None:
            return
        self._custom_receiver_key = None
        self._apply_updates({
            "targetFingerprint": "",
            "hasPinnedKey": False,
            "senderStatus": "已切换为双向六位码直接配对模式。",
        })

    @Slot(QUrl)
    def exportReceiverKey(self, url: QUrl) -> None:
        if not url.isLocalFile() or not self._state["receiverFingerprint"]:
            return
        try:
            key = load_public_key(self._receiver_public_key)
            if key_fingerprint(key) != self._state["receiverFingerprint"]:
                raise ValueError("本地公钥与接收服务的指纹不匹配。")
            with Path(url.toLocalFile()).open("xb") as output:
                output.write(
                    key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
                )
            self._apply_updates({"keyExportStatus": "公钥已导出。", **self._toast_fields("接收公钥已导出", "success")})
        except (OSError, ValueError) as exc:
            self._apply_updates({"keyExportStatus": str(exc), **self._toast_fields(str(exc), "error")})

    @Slot()
    def openReceiverFolder(self) -> None:
        try:
            self._received.mkdir(parents=True, exist_ok=True)
            if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._received))):
                self._apply_updates(self._toast_fields("无法打开收件目录", "error"))
        except OSError as exc:
            self._apply_updates(self._toast_fields(str(exc), "error"))

    @Slot(str)
    def unlockKeys(self, passphrase: str) -> None:
        if self._closing or not self._state["keysLocked"]:
            return
        if not passphrase:
            self._apply_updates({"unlockError": "请输入解锁口令。"})
            return
        try:
            for path in (self._receiver_keys / "receiver-private.pem", self._sender_private_key):
                if is_private_key_encrypted(path):
                    load_private_key(path, passphrase=passphrase)
        except (OSError, ValueError, KeyPassphraseError) as exc:
            self._apply_updates({"unlockError": str(exc), **self._toast_fields(str(exc), "error")})
            return
        self._key_passphrase = passphrase
        self._apply_updates({
            "keysLocked": False,
            "unlockError": "",
            "receiverStatus": "私钥已解锁，正在准备接收服务…",
            **self._toast_fields("私钥已解锁", "success"),
        })
        if self._state["role"] == "receive" and not self._receiver_paused and self._server is None:
            self.startReceiver()

    @Slot(str, str, str)
    def updateKeyPassphrase(self, old_passphrase: str, new_passphrase: str, confirm_passphrase: str) -> None:
        if self._closing or self._state["senderBusy"] or self._state["receiverBusy"] or self._state["keysLocked"]:
            return
        if new_passphrase != confirm_passphrase:
            msg = "两次输入的新口令不一致。"
            self._apply_updates({"keySecurityStatus": msg, **self._toast_fields(msg, "error")})
            return
        if new_passphrase and len(new_passphrase) < 6:
            msg = "为保证保护强度，新口令长度至少为 6 位。"
            self._apply_updates({"keySecurityStatus": msg, **self._toast_fields(msg, "error")})
            return
        old_secret = old_passphrase if self._state["keysEncrypted"] else None
        if self._state["keysEncrypted"] and not old_passphrase:
            msg = "修改或移除口令前请先输入当前口令。"
            self._apply_updates({"keySecurityStatus": msg, **self._toast_fields(msg, "error")})
            return

        recv_priv = self._receiver_keys / "receiver-private.pem"
        send_priv = self._sender_private_key
        try:
            self._ensure_keys(self._receiver_keys, "receiver")
            self._ensure_keys(self._sender_keys, "sender")
            reencrypt_private_key(recv_priv, old_passphrase=old_secret, new_passphrase=new_passphrase or None)
            try:
                reencrypt_private_key(send_priv, old_passphrase=old_secret, new_passphrase=new_passphrase or None)
            except (OSError, ValueError, KeyPassphraseError):
                reencrypt_private_key(recv_priv, old_passphrase=new_passphrase or None, new_passphrase=old_secret)
                raise
        except (OSError, ValueError, KeyPassphraseError) as exc:
            self._apply_updates({"keySecurityStatus": str(exc), **self._toast_fields(str(exc), "error")})
            return

        self._key_passphrase = new_passphrase or None
        encrypted = bool(new_passphrase)
        status = "已启用 PKCS#8 口令加密，下次启动需输入口令解锁。" if encrypted else "已移除私钥口令（当前仅依赖文件权限隔离）。"
        self._apply_updates({
            "keysEncrypted": encrypted,
            "keySecurityStatus": status,
            **self._toast_fields("私钥口令设置已更新", "success"),
        })

    def _ensure_keys(self, directory: Path, role: str) -> None:
        if not (directory / f"{role}-private.pem").exists():
            generate_key_pair(directory, role=role, passphrase=self._key_passphrase)

    def _received_file(self, transfer_id: str, filename: str) -> None:
        file_path = self._received / transfer_id / filename
        try:
            size_label = _format_size(file_path.stat().st_size)
        except OSError:
            size_label = ""
        self._post(
            receipt={"id": transfer_id, "name": filename, "size": size_label, "time": time.strftime("%H:%M")},
            toast=(f"已收到文件：{filename}", "success"),
        )

    def _ensure_server(self):
        settings = self._settings
        self._ensure_keys(self._receiver_keys, "receiver")
        private_key = load_private_key(self._receiver_keys / "receiver-private.pem", passphrase=self._key_passphrase)
        if self._server is None:
            trust = SessionTrust(idle_timeout=settings.idle_timeout)
            history = TransferHistory(self._data_dir / "keys" / "transfer_history.sqlite3")
            self._server = create_server(
                settings.host, settings.port, private_key=private_key, trust=trust,
                history=history, output_dir=self._received, on_saved=self._received_file,
                max_file_size=settings.max_receive_mib * MIB,
            )
            self._trust, self._history = trust, history
            self._server_thread = Thread(target=self._server.serve_forever, daemon=True)
            self._server_thread.start()
            self._post(receiverRunning=True, receiverFingerprint=key_fingerprint(private_key.public_key()))
        return private_key

    @Slot()
    def toggleReceiver(self) -> None:
        if self._closing or self._state["receiverBusy"] or self._state["keysLocked"]:
            return
        if self._server is not None:
            self.stopReceiver()
        else:
            self.startReceiver()

    @Slot()
    def startReceiver(self) -> None:
        if self._closing or self._state["receiverBusy"] or self._server is not None or self._state["keysLocked"]:
            return
        self._receiver_paused = False
        self._apply_updates({"receiverBusy": True})

        def start():
            try:
                self._ensure_server()
                self._post(
                    receiverStatus="接收服务运行中。点击「开放配对」以允许附近设备建立加密会话。",
                    toast=("接收服务已开启", "success"),
                )
            except (OSError, ValueError, sqlite3.Error) as exc:
                self._post(receiverStatus=str(exc), toast=(str(exc), "error"))
            finally:
                self._post(receiverBusy=False)

        self._run(start)

    def _receive_pairing(self) -> None:
        try:
            private_key = self._ensure_server()
            receiver_id = key_fingerprint(private_key.public_key())
            settings = self._settings

            def register(session_id, public_key, ip):
                self._history.remember_device(
                    receiver_id, key_fingerprint(public_key), f"发送端 {ip}", ip,
                )
                self._trust.authorize(session_id, public_key)

            def approve(timeout):
                self._post(canApprove=True, receiverStatus="发送端已确认，请核对六位配对码后允许配对。")
                if not self._receiver_decision.wait(timeout):
                    raise TimeoutError("等待配对确认超时")
                return self._approved

            pair_receiver(
                private_key, host=settings.host, port=settings.pair_port, timeout=settings.pair_timeout,
                on_listen=lambda: self._post(receiverStatus="配对窗口已开放，等待发送端连接…", pairWindow=True),
                show_code=lambda code: self._post(
                    receiverCode=code, pairWindow=False,
                    receiverStatus="已生成六位配对码，等待发送端核对确认…",
                ),
                approve=approve, register_sender=register, cancelled=self._receiver_cancel,
            )
            self._post(
                receiverStatus="配对成功，临时信任会话已建立，可接收文件。",
                toast=("配对成功，可开始接收文件", "success"),
            )
        except (OSError, ValueError, sqlite3.Error) as exc:
            self._post(receiverStatus=str(exc), toast=(str(exc), "info"))
        finally:
            self._post(receiverBusy=False, receiverPairing=False, receiverCode="", canApprove=False, pairWindow=False)

    @Slot()
    def startPairing(self) -> None:
        if self._closing or self._state["receiverBusy"] or self._server is None:
            return
        self._receiver_cancel = Event()
        self._receiver_decision = Event()
        self._approved = False
        self._apply_updates({"receiverBusy": True, "receiverPairing": True, "receiverStatus": "正在开放配对窗口…"})
        self._run(self._receive_pairing)

    @Slot()
    def approvePairing(self) -> None:
        if self._state["canApprove"] and not self._closing:
            self._approved = True
            self._apply_updates({"canApprove": False})
            self._receiver_decision.set()

    @Slot()
    def cancelReceiverPairing(self) -> None:
        self._receiver_cancel.set()
        self._receiver_decision.set()

    def _stop_server(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server_thread.join()
            self._server.server_close()
            self._server = self._server_thread = self._trust = self._history = None

    @Slot()
    def stopReceiver(self) -> None:
        self._stop_receiver(restart=False)

    def _stop_receiver(self, *, restart: bool) -> None:
        if self._closing or self._state["receiverBusy"] or self._server is None:
            return
        self._receiver_paused = not restart
        self._apply_updates({"receiverBusy": True, "receiverStatus": "正在停止接收服务…"})

        def stop():
            self._stop_server()
            self._post(receiverRunning=False, receiverStatus="接收服务已关闭，所有临时会话已清除。")
            if restart:
                try:
                    self._ensure_server()
                    self._post(
                        receiverStatus="新设置已生效，原有会话需重新配对。",
                        toast=("接收服务已按新设置重启", "info"),
                    )
                except (OSError, ValueError, sqlite3.Error) as exc:
                    self._post(
                        receiverStatus=str(exc),
                        settingsStatus=f"设置已保存，接收服务启动失败：{exc}",
                        toast=(str(exc), "error"),
                    )
            else:
                self._post(toast=("接收服务已关闭", "info"))
            self._post(receiverBusy=False)

        self._run(stop)

    @Slot()
    def connectSender(self) -> None:
        if (
            self._closing or not self._state["targetSelected"] or self._state["senderBusy"]
            or self._session is not None or self._state["keysLocked"]
        ):
            return
        self._sender_cancel = Event()
        self._sender_decision = Event()
        self._sender_approved = False
        host, _, pair_port = self._target
        local = self._settings
        pinned_key = self._custom_receiver_key
        use_local_key = self._state["targetLocal"] and pinned_key is None and self._receiver_public_key.exists()
        self._apply_updates({
            "senderBusy": True,
            "senderPairing": True,
            "senderCanApprove": False,
            "senderStatus": "正在与接收端建立 X25519 安全握手…",
        })

        def connect():
            peer_key_holder = [None]
            try:
                expected_key = pinned_key
                if expected_key is None and use_local_key:
                    expected_key = load_public_key(self._receiver_public_key)

                def on_key(key):
                    peer_key_holder[0] = key
                    self._post(targetFingerprint=key_fingerprint(key))

                def approve_sender(timeout):
                    self._post(
                        senderCanApprove=True,
                        senderStatus="请核对接收端显示的六位配对码，一致后点击确认。",
                    )
                    if not self._sender_decision.wait(timeout):
                        raise TimeoutError("等待发送端确认超时")
                    return self._sender_approved

                self._ensure_keys(self._sender_keys, "sender")
                self._session = pair_sender(
                    load_private_key(self._sender_private_key, passphrase=self._key_passphrase),
                    host=host,
                    port=pair_port,
                    timeout=local.pair_timeout,
                    expected_receiver=expected_key,
                    on_receiver_key=on_key,
                    approve=None if expected_key is not None else approve_sender,
                    show_code=lambda code: self._post(
                        senderCode=code,
                        senderStatus="请与接收端核对六位配对码。" if expected_key is None
                        else "公钥指纹已校验，请在接收端核对并确认六位配对码。",
                    ),
                    cancelled=self._sender_cancel,
                )
                self._session_receiver_key = expected_key or peer_key_holder[0]
                self._post(
                    senderConnected=True,
                    senderStatus="安全会话已建立，随时可加密发送文件。",
                    toast=("配对成功，安全会话已连接", "success"),
                )
            except (OSError, ValueError) as exc:
                self._post(senderStatus=str(exc), toast=(str(exc), "error"))
            finally:
                self._post(senderBusy=False, senderPairing=False, senderCanApprove=False, senderCode="")

        self._run(connect)

    @Slot()
    def approveSenderPairing(self) -> None:
        if self._state["senderCanApprove"] and not self._closing:
            self._sender_approved = True
            self._apply_updates({"senderCanApprove": False, "senderStatus": "已确认，等待接收端批准…"})
            self._sender_decision.set()

    @Slot()
    def cancelSenderPairing(self) -> None:
        self._sender_cancel.set()
        self._sender_decision.set()

    @Slot(QUrl)
    def selectFile(self, url: QUrl) -> None:
        if url.isLocalFile():
            path = Path(url.toLocalFile())
            if path.is_file():
                try:
                    size_text = _format_size(path.stat().st_size)
                except OSError:
                    size_text = ""
                self._apply_updates({
                    "filePath": str(path),
                    "fileName": path.name,
                    "fileSize": size_text,
                    "transferId": "",
                    "lastSendFailed": False,
                })

    @Slot()
    def clearFile(self) -> None:
        if self._state["senderBusy"]:
            return
        self._apply_updates({"filePath": "", "fileName": "", "fileSize": "", "transferId": "", "lastSendFailed": False})

    @Slot(str)
    def setFileCipher(self, value: str) -> None:
        if self._closing or self._state["senderBusy"]:
            return
        try:
            cipher = FileCipher(value)
        except ValueError:
            return
        self._apply_updates({"fileCipher": cipher.value})

    def _send(self, retry: bool) -> None:
        if self._closing or self._session is None or self._state["senderBusy"]:
            return
        if retry and self._last_request is None:
            return
        if not retry and not self._state["filePath"]:
            return
        path = Path(self._state["filePath"])
        host, port, _ = self._target
        cipher = FileCipher(self._state["fileCipher"])
        self._apply_updates({
            "senderBusy": True,
            "transferId": "",
            "sendProgress": 0.0,
            "sendProgressText": "正在准备流式加密…",
            "lastSendFailed": False,
            "senderStatus": "正在重发原签名流式请求…" if retry else f"正在使用 {FILE_CIPHER_LABELS[cipher]} 分块加密并发送…",
        })

        def send():
            last_report = 0.0

            def on_progress(sent: int, total: int) -> None:
                nonlocal last_report
                now = time.monotonic()
                if total <= 0:
                    self._post(sendProgress=1.0, sendProgressText="0 B / 0 B · 100%")
                    return
                if sent < total and now - last_report < 0.05:
                    return
                last_report = now
                ratio = min(1.0, sent / total)
                self._post(
                    sendProgress=ratio,
                    sendProgressText=f"{_format_size(sent)} / {_format_size(total)} · {int(ratio * 100)}%",
                )

            try:
                if not retry:
                    self._last_request = None
                    self._last_request = prepare_file_stream(
                        path, self._session_receiver_key, self._sender_private_key, session_id=self._session,
                        cipher=cipher, sender_passphrase=self._key_passphrase,
                    )
                transfer_id = submit_file_stream(
                    self._last_request, host=host, port=port, on_progress=on_progress,
                )
                self._post(
                    transferId=transfer_id,
                    sendProgress=1.0,
                    sendProgressText="",
                    senderStatus="已收到原请求的去重回执。" if retry else "文件已分块加密送达并通过完整性校验。",
                    canRetry=True,
                    lastSendFailed=False,
                    toast=("文件发送成功", "success"),
                )
            except (OSError, ValueError, http.client.HTTPException) as exc:
                self._post(
                    sendProgress=0.0,
                    sendProgressText="",
                    senderStatus=str(exc),
                    canRetry=self._last_request is not None,
                    lastSendFailed=self._last_request is not None,
                    toast=(str(exc), "error"),
                )
                if isinstance(exc, TransferRejected) and exc.status == 403:
                    self._session = None
                    self._last_request = None
                    self._post(senderConnected=False, canRetry=False, lastSendFailed=False)
            finally:
                self._post(senderBusy=False)

        self._run(send)

    @Slot()
    def sendSelected(self) -> None:
        self._send(retry=False)

    @Slot()
    def retryLast(self) -> None:
        self._send(retry=True)

    def _end_sender_session(self) -> str:
        session, self._session = self._session, None
        self._session_receiver_key = None
        self._last_request = None
        if session is None:
            return "当前没有发送会话。"
        try:
            host, port, _ = self._target
            close_session(
                session, self._sender_private_key, host=host, port=port,
                sender_passphrase=self._key_passphrase,
            )
            return "会话已结束，接收端已撤销临时信任。"
        except TransferRejected as exc:
            if exc.status == 403:
                return "会话已失效，可重新配对。"
            return str(exc)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            return f"未收到关闭回执：{exc}"

    @Slot()
    def disconnectSender(self) -> None:
        if self._closing or self._state["senderBusy"] or self._session is None:
            return
        self._apply_updates({"senderBusy": True})

        def disconnect():
            status = self._end_sender_session()
            self._post(
                senderBusy=False,
                senderConnected=False,
                canRetry=False,
                lastSendFailed=False,
                senderStatus=status,
                toast=("已断开加密会话", "info"),
            )

        self._run(disconnect)

    @Slot()
    def requestClose(self) -> None:
        if self._closing:
            return
        self._closing = True
        self._apply_updates({"closing": True})
        self._discovery.close()
        self.cancelReceiverPairing()
        self.cancelSenderPairing()
        workers = tuple(self._workers)

        def shutdown():
            for worker in workers:
                worker.join()
            self._end_sender_session()
            self._stop_server()
            self._post(canClose=True)

        Thread(target=shutdown, daemon=True).start()

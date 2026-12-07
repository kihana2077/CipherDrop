"""通过 RFC 2365 局域网组播（TTL=1）在同一 IPv4 子网通告并发现本应用的接收服务。"""

import ipaddress
import json
import re
import time
from dataclasses import dataclass
from uuid import uuid4

from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtNetwork import QAbstractSocket, QHostAddress, QNetworkInterface, QUdpSocket


MULTICAST_GROUP = "239.24.13.30"  # RFC 2365 私有管理范围组播地址
MULTICAST_TTL = 1  # 限定仅在当前直连局域网内传播
DISCOVERY_PORT = 8767  # 本应用专用 UDP 组播发现端口
ANNOUNCE_MS = 3000
DEVICE_TTL = 12
SERVICE = "secure-transfer/1"
PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_IDENT = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class LanAddress:
    address: str
    network: ipaddress.IPv4Network
    label: str
    interface_name: str = ""


def is_local_target(value: str) -> bool:
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return address == ipaddress.IPv4Address("127.0.0.1") or any(address in net for net in PRIVATE_NETWORKS)


def local_addresses() -> list[LanAddress]:
    result = {}
    loopback_name = ""
    for interface in QNetworkInterface.allInterfaces():
        if not interface.flags() & QNetworkInterface.InterfaceFlag.IsUp:
            continue
        if interface.flags() & QNetworkInterface.InterfaceFlag.IsLoopBack:
            loopback_name = interface.name()
        for entry in interface.addressEntries():
            host, prefix = entry.ip().toString(), entry.prefixLength()
            if host != "127.0.0.1" and is_local_target(host) and 1 <= prefix < 31:
                result[host] = LanAddress(
                    host, ipaddress.IPv4Network(f"{host}/{prefix}", strict=False),
                    f"{host}  ·  {interface.humanReadableName()}",
                    interface.name(),
                )
    return [
        *result.values(),
        LanAddress("127.0.0.1", ipaddress.IPv4Network("127.0.0.0/8"), "127.0.0.1  ·  本机测试", loopback_name),
    ]


def parse_announcement(payload: bytes, source: str, network: ipaddress.IPv4Network) -> dict | None:
    """只接受同子网的本应用通告，连接地址使用 UDP 数据包的来源 IP。"""
    if len(payload) > 768 or not is_local_target(source) or ipaddress.IPv4Address(source) not in network:
        return None
    try:
        message = json.loads(payload)
    except (ValueError, RecursionError):
        return None
    if not isinstance(message, dict) or message.get("service") != SERVICE:
        return None
    identity, name = message.get("id"), message.get("name")
    port, pair_port, pairing = message.get("port"), message.get("pairPort"), message.get("pairing")
    if not isinstance(identity, str) or not _IDENT.fullmatch(identity):
        return None
    if not isinstance(name, str) or not 1 <= len(name) <= 40 or not name.isprintable():
        return None
    if any(type(value) is not int or not 1 <= value <= 65535 for value in (port, pair_port)):
        return None
    if port == pair_port or type(pairing) is not bool:
        return None
    return {"id": identity, "name": name, "host": source, "port": port,
            "pairPort": pair_port, "pairing": pairing}


class LanDiscovery(QObject):
    changed = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.address = None
        self._group = QHostAddress(MULTICAST_GROUP)
        self._socket = QUdpSocket(self)
        self._socket.readyRead.connect(self._read)
        self._timer = QTimer(self, interval=ANNOUNCE_MS)
        self._timer.timeout.connect(self._tick)
        self._identity = uuid4().hex
        self._devices = {}
        self._offer = None
        self.status = "自动发现已关闭。"

    def configure(self, address: LanAddress, enabled: bool) -> None:
        self._send_offline()
        self._timer.stop()
        self._socket.close()
        self._devices.clear()
        self.address = address
        if not enabled:
            self.status = "自动发现已关闭。"
        else:
            flags = QAbstractSocket.BindFlag.ShareAddress | QAbstractSocket.BindFlag.ReuseAddressHint
            if self._socket.bind(QHostAddress.SpecialAddress.AnyIPv4, DISCOVERY_PORT, flags):
                self._socket.setSocketOption(QAbstractSocket.SocketOption.MulticastTtlOption, MULTICAST_TTL)
                self._socket.setSocketOption(QAbstractSocket.SocketOption.MulticastLoopbackOption, 1)
                iface = (
                    QNetworkInterface.interfaceFromName(address.interface_name)
                    if address.interface_name else QNetworkInterface()
                )
                if iface.isValid():
                    self._socket.setMulticastInterface(iface)
                    joined = self._socket.joinMulticastGroup(self._group, iface)
                else:
                    joined = self._socket.joinMulticastGroup(self._group)
                if joined:
                    scope = "本机回环" if address.address == "127.0.0.1" else "局域网"
                    self.status = f"正在监听{scope}组播 {MULTICAST_GROUP}:{DISCOVERY_PORT}…"
                    self._timer.start()
                    self._announce()
                    self.probe()
                else:
                    self._socket.close()
                    self.status = "无法加入组播组，可手动填写接收地址。"
            else:
                self.status = "无法监听发现端口，可手动填写接收地址。"
        self.changed.emit()

    def advertise(self, name: str | None, port: int, pair_port: int, pairing: bool = False) -> None:
        offer = None if name is None else {
            "service": SERVICE, "id": self._identity, "name": name,
            "port": port, "pairPort": pair_port, "pairing": pairing,
        }
        if offer != self._offer:
            was_active = self._offer is not None
            self._offer = offer
            if offer is not None:
                self._announce()
            elif was_active:
                self._send_offline()

    def _send_datagram(self, payload: bytes) -> None:
        if self._timer.isActive() and self.address is not None:
            self._socket.writeDatagram(payload, self._group, DISCOVERY_PORT)

    def probe(self) -> None:
        """主动向组播组发送一次发现探测，让同子网在线接收端立即回复通告。"""
        payload = json.dumps({"service": SERVICE, "id": self._identity, "probe": True}).encode("utf-8")
        self._send_datagram(payload)

    def _send_offline(self) -> None:
        payload = json.dumps({"service": SERVICE, "id": self._identity, "offline": True}).encode("utf-8")
        self._send_datagram(payload)

    def _announce(self) -> None:
        if self._offer is not None:
            payload = json.dumps(self._offer, ensure_ascii=False).encode("utf-8")
            self._send_datagram(payload)

    def _tick(self) -> None:
        self._announce()
        deadline = time.monotonic() - DEVICE_TTL
        expired = [identity for identity, (_, last_seen) in self._devices.items() if last_seen < deadline]
        for identity in expired:
            del self._devices[identity]
        if expired:
            self.changed.emit()

    def _read(self) -> None:
        changed = False
        while self._socket.hasPendingDatagrams():
            datagram = self._socket.receiveDatagram(769)
            raw = bytes(datagram.data())
            source = datagram.senderAddress().toString().removeprefix("::ffff:")
            if self.address is None or len(raw) > 768 or not is_local_target(source):
                continue
            if ipaddress.IPv4Address(source) not in self.address.network:
                continue
            try:
                msg = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            if not isinstance(msg, dict) or msg.get("service") != SERVICE:
                continue
            msg_id = msg.get("id")
            if not isinstance(msg_id, str) or not _IDENT.fullmatch(msg_id) or msg_id == self._identity:
                continue
            if msg.get("probe") is True:
                self._announce()
                continue
            if msg.get("offline") is True:
                if (source, msg_id) in self._devices:
                    del self._devices[(source, msg_id)]
                    changed = True
                continue
            device = parse_announcement(raw, source, self.address.network)
            if device is None:
                continue
            # 来源 IP 与服务编号一起区分同端口的不同设备。
            identity = (device["host"], device["id"])
            previous = self._devices.get(identity)
            if previous is None and len(self._devices) >= 100:
                continue
            changed |= previous is None or previous[0] != device
            self._devices[identity] = (device, time.monotonic())
        if changed:
            self.changed.emit()

    def entries(self) -> list[dict]:
        return sorted((device for device, _ in self._devices.values()),
                      key=lambda device: (not device["pairing"], device["name"], device["host"], device["port"]))

    def close(self) -> None:
        self._send_offline()
        self._timer.stop()
        self._socket.close()

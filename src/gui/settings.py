"""保存桌面端的地址、端口、配对时限和接收上限。"""

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile

from ..core.stream import DEFAULT_STREAM_MAX_FILE_SIZE, MAX_STREAM_FILE_SIZE

MIB = 1024 * 1024
DEFAULT_RECEIVE_MIB = DEFAULT_STREAM_MAX_FILE_SIZE // MIB
MAX_RECEIVE_MIB = MAX_STREAM_FILE_SIZE // MIB


@dataclass(frozen=True)
class DesktopSettings:
    host: str = ""
    name: str = "我的接收端"
    port: int = 8765
    pair_port: int = 8766
    pair_timeout: int = 120
    idle_timeout: int = 600
    max_receive_mib: int = DEFAULT_RECEIVE_MIB
    discovery: bool = True

    def validate(self) -> None:
        if not isinstance(self.host, str):
            raise ValueError("请选择本机地址")
        if not isinstance(self.name, str) or not 1 <= len(self.name) <= 40 or not self.name.isprintable():
            raise ValueError("设备名称应为 1 至 40 个可见字符")
        for value, lower, upper, label in (
            (self.port, 1, 65535, "文件端口"),
            (self.pair_port, 1, 65535, "配对端口"),
            (self.pair_timeout, 10, 600, "配对时限（秒）"),
            (self.idle_timeout, 10, 3600, "空闲时限（秒）"),
            (self.max_receive_mib, 1, MAX_RECEIVE_MIB, "接收大小（MiB）"),
        ):
            if type(value) is not int or not lower <= value <= upper:
                raise ValueError(f"{label}应在 {lower} 至 {upper} 之间")
        if self.port == self.pair_port:
            raise ValueError("配对和文件传输需要不同的 TCP 端口")
        if type(self.discovery) is not bool:
            raise ValueError("自动发现设置无效")

    @classmethod
    def load(cls, path: Path) -> "DesktopSettings":
        try:
            settings = cls(**json.loads(path.read_text()))
        except FileNotFoundError:
            return cls()
        settings.validate()
        return settings

    def save(self, path: Path) -> None:
        self.validate()
        path.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as temporary:
            staged = Path(temporary.name)
            try:
                json.dump(asdict(self), temporary, ensure_ascii=False, indent=2)
                temporary.close()
                staged.replace(path)
            finally:
                staged.unlink(missing_ok=True)

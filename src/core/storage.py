"""把通过校验的文件按传输编号和原文件名原子保存（支持单包与流式写入）。"""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import BinaryIO


def save_transfer(output_dir: Path, transfer_id: str, filename: str, data: bytes) -> None:
    with open_transfer_writer(output_dir, transfer_id, filename) as writer:
        writer.write(data)


@contextmanager
def open_transfer_writer(output_dir: Path, transfer_id: str, filename: str) -> Iterator[BinaryIO]:
    """创建独立目录与同目录临时文件供流式写入；全部校验通过才原子改名，异常自动回滚清理。"""
    transfer_dir = output_dir / transfer_id  # 每次传输单独建目录，保留同名文件
    transfer_dir.mkdir(mode=0o700)
    temporary_path: Path | None = None
    succeeded = False
    try:
        with NamedTemporaryFile(dir=output_dir, delete=False) as temporary:
            temporary_path = Path(temporary.name)
            yield temporary
            temporary.flush()
        temporary_path.replace(transfer_dir / filename)
        succeeded = True
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        if not succeeded:
            try:
                transfer_dir.rmdir()
            except OSError:
                pass

"""把通过校验的文件按传输编号和原文件名保存。"""

from pathlib import Path
from tempfile import NamedTemporaryFile


def save_transfer(output_dir: Path, transfer_id: str, filename: str, data: bytes) -> None:
    transfer_dir = output_dir / transfer_id  # 每次传输单独建目录，保留同名文件
    transfer_dir.mkdir(mode=0o700)
    try:
        # 写完临时文件后再移动到最终路径，避免留下半写入文件。
        with NamedTemporaryFile(dir=output_dir, delete=False) as temporary:
            temporary_path = Path(temporary.name)
            try:
                temporary.write(data)
                temporary.close()
                temporary_path.replace(transfer_dir / filename)
            finally:
                temporary_path.unlink(missing_ok=True)
    except OSError:
        transfer_dir.rmdir()
        raise

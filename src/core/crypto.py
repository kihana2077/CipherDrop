"""生成和加载密钥，封装加密包，并执行签名、验签和解密。"""

import base64
import hashlib
import json
import os
import secrets
from contextlib import ExitStack
from enum import Enum
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305


MAX_FILE_SIZE = 10 * 1024 * 1024  # 原文件内容上限
VERSION = 3  # 保留 AES-256-GCM 加密包原有的格式和认证数据
CHACHA_VERSION = 4  # 新版加密包使用 ChaCha20-Poly1305
AAD = b"hybrid-file-transfer/v3"
KEY_SIZE = 32  # 两种文件加密算法均使用 256 位密钥
NONCE_SIZE = 12  # 随机 nonce 的字节数
TAG_SIZE = 16  # 密文末尾的认证标签长度
FILENAME_LENGTH_SIZE = 4  # 文件名长度字段占用的字节数
MAX_FILENAME_BYTES = 255  # 文件名的 UTF-8 字节数上限


class FileCipher(str, Enum):
    AES_256_GCM = "aes-256-gcm"
    CHACHA20_POLY1305 = "chacha20-poly1305"

    def __str__(self) -> str:
        return self.value


FILE_CIPHER_LABELS = {
    FileCipher.AES_256_GCM: "AES-256-GCM",
    FileCipher.CHACHA20_POLY1305: "ChaCha20-Poly1305",
}
# 加密包版本唯一确定算法。外层签名和每种算法的认证数据都绑定版本。
_CIPHER_PROFILES = {
    FileCipher.AES_256_GCM: (VERSION, AESGCM, AAD),
    FileCipher.CHACHA20_POLY1305: (CHACHA_VERSION, ChaCha20Poly1305, b"hybrid-file-transfer/v4"),
}
_PROFILES_BY_VERSION = {version: (cipher_type, aad) for version, cipher_type, aad in _CIPHER_PROFILES.values()}


class ProtocolVersionError(ValueError):
    """加密包缺少协议版本或版本不匹配。"""


class FileSizeError(ValueError):
    """原文件内容超过接收端配置的上限。"""


class KeyPassphraseError(ValueError):
    """私钥已加密但缺少口令，或提供的口令不正确。"""


def _encode_passphrase(passphrase: str | bytes | None) -> bytes | None:
    if passphrase is None:
        return None
    raw = passphrase.encode("utf-8") if isinstance(passphrase, str) else passphrase
    return raw if raw else None


def is_private_key_encrypted(path: Path) -> bool:
    """判断 PEM 私钥文件是否采用 PKCS#8 口令加密封装。"""
    if not path.is_file():
        return False
    return b"BEGIN ENCRYPTED PRIVATE KEY" in path.read_bytes()[:128]


def _serialize_private_key(private_key: rsa.RSAPrivateKey, passphrase: str | bytes | None = None) -> bytes:
    secret = _encode_passphrase(passphrase)
    encryption = (
        serialization.BestAvailableEncryption(secret)
        if secret is not None else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        encryption,
    )


def generate_key_pair(key_dir: Path, *, role: str, passphrase: str | bytes | None = None) -> None:
    key_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    private_path = key_dir / f"{role}-private.pem"
    public_path = key_dir / f"{role}-public.pem"
    if private_path.exists() or public_path.exists():
        raise FileExistsError(
            f"密钥文件已存在，请用 --key-dir 选择其他目录（{key_dir}）"
        )

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = _serialize_private_key(private_key, passphrase)
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL  # 独占创建，保护已有密钥
    with ExitStack() as rollback:
        descriptor = os.open(private_path, flags, 0o600)
        rollback.callback(private_path.unlink, missing_ok=True)
        with os.fdopen(descriptor, "wb") as private_file:
            private_file.write(private_pem)
        with public_path.open("xb") as public_file:
            rollback.callback(public_path.unlink, missing_ok=True)
            public_file.write(public_pem)
        rollback.pop_all()  # 两份密钥都写入成功后取消清理


def load_public_key(path: Path) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("公钥必须是 RSA 公钥")
    return key


def load_private_key(path: Path, *, passphrase: str | bytes | None = None) -> rsa.RSAPrivateKey:
    raw = path.read_bytes()
    encrypted = b"BEGIN ENCRYPTED PRIVATE KEY" in raw[:128]
    secret = _encode_passphrase(passphrase)
    if encrypted and secret is None:
        raise KeyPassphraseError("私钥已启用口令加密，请先输入解锁口令")
    try:
        key = serialization.load_pem_private_key(raw, password=secret if encrypted else None)
    except (ValueError, TypeError) as exc:
        if encrypted:
            raise KeyPassphraseError("私钥口令错误或私钥文件损坏") from exc
        raise ValueError("私钥文件格式无效") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("私钥必须是 RSA 私钥")
    return key


def reencrypt_private_key(
    path: Path, *, old_passphrase: str | bytes | None = None, new_passphrase: str | bytes | None = None,
) -> None:
    """校验旧口令后，以 0o600 临时文件原子替换更新本地 PKCS#8 私钥加密口令。"""
    key = load_private_key(path, passphrase=old_passphrase)
    updated_pem = _serialize_private_key(key, new_passphrase)
    temp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        descriptor = os.open(temp_path, flags, 0o600)
        with os.fdopen(descriptor, "wb") as temp_file:
            temp_file.write(updated_pem)
        temp_path.replace(path)
    finally:
        temp_path.unlink(missing_ok=True)


def public_key_der(public_key: rsa.RSAPublicKey) -> bytes:
    """用统一的 DER 格式表示公钥，供计算指纹和本地保存。"""
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def key_fingerprint(public_key: rsa.RSAPublicKey) -> str:
    return hashlib.sha256(public_key_der(public_key)).hexdigest()


def _oaep() -> padding.OAEP:
    """配置 RSA-OAEP，用于封装文件加密密钥。"""
    return padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _pss() -> padding.PSS:
    """配置 RSA-PSS 签名，使用 SHA-256 和 32 字节随机盐。"""
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def sign_payload(payload: bytes, signing_key: rsa.RSAPrivateKey) -> bytes:
    return signing_key.sign(payload, _pss(), hashes.SHA256())


def verify_payload(payload: bytes, signature: bytes, sender_key: rsa.RSAPublicKey) -> None:
    sender_key.verify(signature, payload, _pss(), hashes.SHA256())


def _validate_filename(filename: str) -> None:
    if filename in {"", ".", ".."} or any(char in filename for char in "/\\:\0"):
        raise ValueError("文件名必须是单个文件名")


def _unpack_file(plaintext: bytes) -> tuple[str, bytes]:
    # 先读取文件名的字节数，再用它确定原文件内容的起点。
    length = int.from_bytes(plaintext[:FILENAME_LENGTH_SIZE], "big")
    filename_end = FILENAME_LENGTH_SIZE + length
    if not 1 <= length <= MAX_FILENAME_BYTES or filename_end > len(plaintext):
        raise ValueError("加密包中的文件名长度无效")
    filename = plaintext[FILENAME_LENGTH_SIZE:filename_end].decode("utf-8")
    _validate_filename(filename)
    return filename, plaintext[filename_end:]


def _create_cipher(cipher_type: type[AESGCM] | type[ChaCha20Poly1305], key: bytes) -> AESGCM | ChaCha20Poly1305:
    try:
        return cipher_type(key)
    except UnsupportedAlgorithm as exc:
        raise ValueError("当前运行环境不支持该文件加密算法") from exc


def encrypt_file(
    data: bytes, public_key: rsa.RSAPublicKey, *, filename: str, cipher: FileCipher = FileCipher.AES_256_GCM,
) -> bytes:
    version, cipher_type, aad = _CIPHER_PROFILES[FileCipher(cipher)]
    _validate_filename(filename)
    filename_bytes = filename.encode("utf-8")
    if len(filename_bytes) > MAX_FILENAME_BYTES:
        raise ValueError("文件名的 UTF-8 编码超过 255 字节")
    # 加密前格式为 4 字节大端文件名长度、UTF-8 文件名、文件内容。
    plaintext = (
        len(filename_bytes).to_bytes(FILENAME_LENGTH_SIZE, "big") + filename_bytes + data
    )
    session_key = os.urandom(KEY_SIZE)  # 每个加密包生成一把新密钥
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = _create_cipher(cipher_type, session_key).encrypt(nonce, plaintext, aad)
    wrapped_key = public_key.encrypt(session_key, _oaep())  # 用接收方公钥封装
    # 二进制字段用 Base64 表示，便于放入 JSON。
    envelope = {
        "version": version,
        "nonce": base64.b64encode(nonce).decode("ascii"),  # 解密需要的随机参数
        "encrypted_key": base64.b64encode(wrapped_key).decode("ascii"),  # 封装后的 AES 密钥
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),  # 密文及认证标签
    }
    return json.dumps(envelope, separators=(",", ":")).encode("ascii")


def decrypt_file(
    payload: bytes, private_key: rsa.RSAPrivateKey, *, max_file_size: int = MAX_FILE_SIZE,
) -> tuple[str, bytes]:
    envelope = json.loads(payload)
    fields = {"version", "nonce", "encrypted_key", "ciphertext"}
    if not isinstance(envelope, dict):
        raise ValueError("加密包格式错误")
    if "version" not in envelope:
        raise ProtocolVersionError("缺少协议版本")
    version = envelope["version"]
    if type(version) is not int or version not in _PROFILES_BY_VERSION:
        raise ProtocolVersionError(f"协议版本不匹配，接收端支持加密包版本 {VERSION} 和 {CHACHA_VERSION}")
    if envelope.keys() != fields:
        raise ValueError("加密包格式错误")
    cipher_type, aad = _PROFILES_BY_VERSION[version]

    nonce = base64.b64decode(envelope["nonce"], validate=True)
    wrapped_key = base64.b64decode(envelope["encrypted_key"], validate=True)
    ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
    if len(nonce) != NONCE_SIZE:
        raise ValueError("nonce 长度错误")
    # 密文上限包含文件内容、文件名元数据和认证标签。
    max_ciphertext_size = max_file_size + FILENAME_LENGTH_SIZE + MAX_FILENAME_BYTES + TAG_SIZE
    if len(ciphertext) > max_ciphertext_size:
        raise FileSizeError("文件超过接收端大小限制")
    if len(ciphertext) < TAG_SIZE:
        raise ValueError("密文长度超出允许范围")

    session_key = private_key.decrypt(wrapped_key, _oaep())  # 用接收方私钥取回文件加密密钥
    if len(session_key) != KEY_SIZE:
        raise ValueError("文件加密密钥长度错误")
    # 认证标签校验通过后才解析文件名并取出文件内容。
    plaintext = _create_cipher(cipher_type, session_key).decrypt(nonce, ciphertext, aad)
    filename, data = _unpack_file(plaintext)
    if len(data) > max_file_size:
        raise FileSizeError("文件超过接收端大小限制")
    return filename, data

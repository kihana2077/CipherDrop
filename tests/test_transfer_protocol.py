"""验证加密包、签名、文件名和协议版本的处理。"""

import base64
import json
import unittest

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from src.core.crypto import (
    CHACHA_VERSION,
    VERSION,
    FileCipher,
    ProtocolVersionError,
    decrypt_file,
    encrypt_file,
    sign_payload,
    verify_payload,
)


class TransferProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.public_key = cls.private_key.public_key()
        cls.signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def test_original_filename_and_contents_round_trip(self):
        filename = "实验数据.tar.gz"
        data = bytes(range(256))
        packet = encrypt_file(data, self.public_key, filename=filename)

        self.assertEqual(set(json.loads(packet)), {"version", "nonce", "encrypted_key", "ciphertext"})
        self.assertEqual(decrypt_file(packet, self.private_key), (filename, data))

    def test_chacha20_poly1305_preserves_original_filename_and_contents(self):
        filename = "实验数据.tar.gz"
        data = bytes(range(256))
        packet = encrypt_file(data, self.public_key, filename=filename, cipher=FileCipher.CHACHA20_POLY1305)
        self.assertEqual(decrypt_file(packet, self.private_key), (filename, data))

        envelope = json.loads(packet)
        self.assertEqual(envelope["version"], CHACHA_VERSION)
        file_key = self.private_key.decrypt(
            base64.b64decode(envelope["encrypted_key"]),
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        plaintext = ChaCha20Poly1305(file_key).decrypt(
            base64.b64decode(envelope["nonce"]), base64.b64decode(envelope["ciphertext"]),
            b"hybrid-file-transfer/v4",
        )
        self.assertTrue(plaintext.endswith(filename.encode() + data))

    def test_rejects_cipher_version_or_ciphertext_changes(self):
        cases = (
            (FileCipher.AES_256_GCM, CHACHA_VERSION),
            (FileCipher.CHACHA20_POLY1305, VERSION),
        )
        for cipher, other_version in cases:
            with self.subTest(cipher=cipher):
                packet = encrypt_file(b"data", self.public_key, filename="file.txt", cipher=cipher)
                envelope = json.loads(packet)
                mismatched = {**envelope, "version": other_version}
                with self.assertRaises(InvalidTag):
                    decrypt_file(json.dumps(mismatched).encode(), self.private_key)
                ciphertext = bytearray(base64.b64decode(envelope["ciphertext"]))
                ciphertext[-1] ^= 1
                envelope["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
                with self.assertRaises(InvalidTag):
                    decrypt_file(json.dumps(envelope).encode(), self.private_key)

    def test_rejects_filenames_that_cannot_be_saved_as_one_name(self):
        for filename in ("", ".", "..", "folder/file.txt", "folder\\file.txt", "文" * 86):
            with self.subTest(filename=filename):
                with self.assertRaises(ValueError):
                    encrypt_file(b"", self.public_key, filename=filename)

    def test_signature_matches_original_bytes_and_sender(self):
        packet = encrypt_file(b"data", self.public_key, filename="file.txt")
        signature = sign_payload(packet, self.signing_key)
        verify_payload(packet, signature, self.signing_key.public_key())

        with self.assertRaises(InvalidSignature):
            verify_payload(packet + b" ", signature, self.signing_key.public_key())
        with self.assertRaises(InvalidSignature):
            verify_payload(packet, signature, self.public_key)

    def test_protocol_version_must_be_present_and_supported(self):
        packet = encrypt_file(b"data", self.public_key, filename="file.txt")
        wrong_version = json.loads(packet)
        wrong_version["version"] = VERSION - 1
        with self.assertRaisesRegex(ProtocolVersionError, "协议版本不匹配"):
            decrypt_file(json.dumps(wrong_version).encode(), self.private_key)

        del wrong_version["version"]
        with self.assertRaisesRegex(ProtocolVersionError, "缺少协议版本"):
            decrypt_file(json.dumps(wrong_version).encode(), self.private_key)

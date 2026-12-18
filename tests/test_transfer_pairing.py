"""验证六码派生一致性，以及承诺对接收方公钥的绑定。"""

import socket
import threading
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa, x25519

from src.core.pairing import _commitment, _session, pair_receiver, pair_sender


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class PairingTests(unittest.TestCase):
    def test_both_parties_derive_the_same_session_and_six_digit_code(self):
        sender = x25519.X25519PrivateKey.generate()
        receiver = x25519.X25519PrivateKey.generate()
        hello = {"type": "hello", "key": "sender public key"}
        response = {"type": "challenge", "key": "receiver public key"}
        nonces = (b"s" * 16, b"r" * 16)

        sent = _session(sender, receiver.public_key(), hello, response, *nonces)
        received = _session(receiver, sender.public_key(), hello, response, *nonces)

        self.assertEqual(sent, received)
        self.assertRegex(sent[1], r"^[0-9]{6}$")

    def test_commitment_changes_if_the_receiver_public_key_changes(self):
        hello = {"type": "hello", "key": "sender public key"}
        original = {"type": "challenge", "key": "receiver public key"}
        replaced = {**original, "key": "another public key"}
        nonce = b"r" * 16

        self.assertNotEqual(_commitment(hello, original, nonce), _commitment(hello, replaced, nonce))

    def test_two_way_six_digit_pairing_without_pre_imported_key(self):
        sender_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        receiver_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        port = _free_port()
        ready = threading.Event()
        codes: dict[str, str] = {}
        peer_keys: list[rsa.RSAPublicKey] = []
        registered: list[str] = []
        receiver_session: list[str] = []

        def run_recv():
            sid = pair_receiver(
                receiver_key, port=port, timeout=10,
                on_listen=ready.set,
                show_code=lambda c: codes.__setitem__("receiver", c),
                approve=lambda _t: True,
                register_sender=lambda s, _k, _ip: registered.append(s),
            )
            receiver_session.append(sid)

        worker = threading.Thread(target=run_recv, daemon=True)
        worker.start()
        self.assertTrue(ready.wait(5))

        sender_session = pair_sender(
            sender_key, port=port, timeout=10,
            show_code=lambda c: codes.__setitem__("sender", c),
            on_receiver_key=peer_keys.append,
            approve=lambda _t: True,
        )
        worker.join(timeout=5)

        self.assertEqual(codes["sender"], codes["receiver"])
        self.assertEqual(len(peer_keys), 1)
        self.assertEqual(receiver_session, [sender_session])
        self.assertEqual(registered, [sender_session])

    def test_pair_sender_requires_either_expected_key_or_approve_callback(self):
        sender_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaises(ValueError):
            pair_sender(sender_key, port=8766, timeout=5, show_code=lambda _c: None)

"""验证临时信任只在当前进程有效，并按空闲时间自动失效。"""

import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import rsa

from src.core.trust import SessionTrust


class SenderTrustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.public_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()

    def test_trust_is_local_to_the_instance_and_can_be_forgotten(self):
        trust = SessionTrust()
        trust.authorize("session", self.public_key)
        self.assertIsNotNone(trust.lookup("session"))
        self.assertIsNone(SessionTrust().lookup("session"))
        trust.forget("session")
        self.assertIsNone(trust.lookup("session"))

    def test_expired_session_cannot_be_renewed(self):
        trust = SessionTrust(idle_timeout=10)
        with patch("src.core.trust.time.monotonic", return_value=0):
            trust.authorize("session", self.public_key)
        with patch("src.core.trust.time.monotonic", return_value=9):
            trust.renew("session")
        with patch("src.core.trust.time.monotonic", return_value=10):
            self.assertIsNotNone(trust.lookup("session"))
        with patch("src.core.trust.time.monotonic", return_value=19):
            trust.renew("session")
            self.assertIsNone(trust.lookup("session"))

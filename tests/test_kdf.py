"""Контрольные векторы, параметры вывода ключей и совместимость."""

import hashlib
import hmac
import shutil
import subprocess
import unittest

from cryptocore.kdf import derive_key, pbkdf2_hmac_sha256


class KdfTests(unittest.TestCase):
    def test_rfc_7914_section_11(self):
        expected = bytes.fromhex(
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
            "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
        )
        self.assertEqual(pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 64), expected)

    def test_lengths_and_repeatability(self):
        password, salt = bytes(range(150)), b"\0" * 100
        for iterations in (1, 2, 17):
            expected = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, 100)
            for length in (1, 31, 32, 33, 64, 100):
                with self.subTest(iterations=iterations, length=length):
                    self.assertEqual(pbkdf2_hmac_sha256(password, salt, iterations, length), expected[:length])
        self.assertEqual(pbkdf2_hmac_sha256(password, salt, 17, 100), expected)

    def test_empty_inputs(self):
        expected = hashlib.pbkdf2_hmac("sha256", b"", b"", 3, 32)
        self.assertEqual(pbkdf2_hmac_sha256(b"", b"", 3, 32), expected)

    def test_invalid_parameters(self):
        for iterations, length in ((0, 1), (-1, 1), (1, 0), (1, 1 << 37)):
            with self.assertRaises(ValueError):
                pbkdf2_hmac_sha256(b"p", b"s", iterations, length)
        for master, context, length in ((b"", "x", 1), (b"k", "", 1), (b"k", "x", 0)):
            with self.assertRaises(ValueError):
                derive_key(master, context, length)

    def test_key_hierarchy(self):
        master, context = bytes(range(32)), "encryption"
        expected = b"".join(
            hmac.digest(master, context.encode() + index.to_bytes(4, "big"), "sha256")
            for index in (1, 2, 3)
        )[:70]
        self.assertEqual(derive_key(master, context, 70), expected)
        self.assertEqual(derive_key(master, context, 70), derive_key(master, context, 70))
        self.assertNotEqual(derive_key(master, "authentication", 70), expected)
        self.assertEqual(derive_key(master, context), expected[:32])

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL отсутствует в PATH")
    def test_openssl_pbkdf2(self):
        password = "пароль".encode()
        salt = bytes(range(16))
        result = subprocess.run(
            ["openssl", "kdf", "-binary", "-keylen", "64", "-kdfopt", "digest:SHA256",
             "-kdfopt", f"hexpass:{password.hex()}", "-kdfopt", f"hexsalt:{salt.hex()}",
             "-kdfopt", "iter:1000", "PBKDF2"],
            check=True, capture_output=True, timeout=15,
        )
        self.assertEqual(pbkdf2_hmac_sha256(password, salt, 1000, 64), result.stdout)

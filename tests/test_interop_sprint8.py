"""Независимые проверки симметричных операций через OpenSSL."""

import shutil
import subprocess
import unittest

from cryptocore.aead import EncryptThenMAC
from cryptocore.cli import decrypt_data
from cryptocore.modes.gcm import GCM
from tests.openssl_gcm import encrypt, load_libcrypto


class OpenSslSprint8Tests(unittest.TestCase):
    def test_gcm_with_aad_and_both_key_sizes(self):
        try:
            load_libcrypto()
        except OSError as error:
            self.skipTest(str(error))
        nonce, data, aad = bytes(range(12)), b"OpenSSL parity", b"metadata\x00"
        for size in (16, 32):
            with self.subTest(key_size=size):
                key = bytes(range(size))
                ciphertext, tag = encrypt(key, nonce, data, aad)
                self.assertEqual(GCM(key, nonce).encrypt_detached(data, aad), (ciphertext, tag))
                self.assertEqual(GCM(key, nonce).decrypt_detached(ciphertext, tag, aad), data)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL отсутствует в PATH")
    def test_classic_modes_both_key_sizes(self):
        data, iv = b"OpenSSL compatibility with partial block", bytes(range(16))
        for size in (16, 32):
            key = bytes(range(size))
            for mode in ("ecb", "cbc", "cfb", "ofb", "ctr"):
                with self.subTest(key_size=size, mode=mode):
                    options = ["openssl", "enc", f"-aes-{size * 8}-{mode}", "-K", key.hex()]
                    if mode != "ecb":
                        options += ["-iv", iv.hex()]
                    reference = self.openssl(options, data)
                    self.assertEqual(decrypt_data(mode, reference, key, iv.hex()), data)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL отсутствует в PATH")
    def test_etm_components_both_key_sizes(self):
        iv, data, aad = bytes(range(16)), b"ETM format parity", b"file metadata"
        for size in (16, 32):
            with self.subTest(key_size=size):
                etm = EncryptThenMAC(bytes(range(size)), encryption_key_size=size)
                ciphertext = self.openssl(
                    ["openssl", "enc", f"-aes-{size * 8}-ctr", "-K", etm.encryption_key.hex(), "-iv", iv.hex()],
                    data,
                )
                tag = self.openssl(
                    ["openssl", "dgst", "-sha256", "-mac", "HMAC", "-macopt",
                     f"hexkey:{etm.mac_key.hex()}", "-binary"],
                    iv + ciphertext + aad,
                )
                self.assertEqual(etm.encrypt(data, aad, iv), iv + ciphertext + tag)
                self.assertEqual(etm.decrypt(iv + ciphertext + tag, aad), data)

    @staticmethod
    def openssl(arguments, data):
        return subprocess.run(arguments, input=data, capture_output=True, check=True, timeout=15).stdout

"""Проверки вспомогательных API и границ параметров."""

import hashlib
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptocore.aead import EncryptThenMAC, decrypt_then_verify, encrypt_then_mac
from cryptocore.aes_block import check_key, decrypt_block, encrypt_block
from cryptocore.cli import decrypt_data, encrypt_data, main
from cryptocore.csprng import generate_random_bytes
from cryptocore.hash import SHA256, hash_file
from cryptocore.mac import HMAC, hmac_file
from cryptocore.modes import decrypt_cbc, decrypt_ctr, encrypt_cbc, encrypt_cfb, encrypt_ctr, encrypt_ofb
from cryptocore.modes.gcm import AuthenticationError, GCM
from cryptocore.padding import remove_pkcs7_padding


class ApiValidationTests(unittest.TestCase):
    def test_bad_blocks_and_keys(self):
        for operation, args in (
            (check_key, (bytes(24),)), (encrypt_block, (b"", bytes(16))),
            (decrypt_block, (b"", bytes(32),)),
        ):
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                operation(*args)

    def test_bad_iv_and_padding(self):
        for operation in (encrypt_cbc, encrypt_cfb, encrypt_ctr, encrypt_ofb, decrypt_cbc, decrypt_ctr):
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                operation(b"x", bytes(16), b"")
        for value in (b"", b"x"):
            with self.assertRaises(ValueError):
                decrypt_cbc(value, bytes(16), bytes(16))
        for value in (b"a", bytes(16), b"a" * 15 + b"\x11"):
            with self.assertRaises(ValueError):
                remove_pkcs7_padding(value)

    def test_hash_copy_can_diverge(self):
        original = SHA256()
        original.update(b"start")
        clone = original.copy()
        clone.update(b"-clone")
        self.assertEqual(original.digest(), hashlib.sha256(b"start").digest())
        self.assertEqual(clone.digest(), hashlib.sha256(b"start-clone").digest())

    def test_file_errors_and_rng_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            absent = str(Path(directory) / "missing")
            with self.assertRaises(OSError):
                hash_file("sha256", absent)
            with self.assertRaises(OSError):
                hmac_file(b"key", absent)
        with patch("cryptocore.csprng.os.urandom", side_effect=OSError("unavailable")):
            with self.assertRaises(OSError):
                generate_random_bytes(16)
        with self.assertRaises(ValueError):
            HMAC(b"key", "invalid")
        with self.assertRaises(ValueError):
            hash_file("invalid", "unused")

    def test_etm_wrappers_and_empty_payload(self):
        key, mac, iv = bytes(16), bytes(32), bytes(16)
        for mode in ("cbc", "cfb", "ctr", "ofb"):
            sealed = encrypt_then_mac(b"", key, mac, b"aad", iv, mode)
            self.assertEqual(decrypt_then_verify(sealed, key, mac, b"aad", mode), b"")
        for args in ((b"",), (b"key", "unsupported")):
            with self.assertRaises(ValueError):
                EncryptThenMAC(*args)
        with self.assertRaises(ValueError):
            EncryptThenMAC.from_keys(key, b"")
        with self.assertRaises(ValueError):
            EncryptThenMAC(b"key", encryption_key_size=24)
        self.assertEqual(len(EncryptThenMAC(bytes(32)).encryption_key), 16)
        with self.assertRaises(ValueError):
            EncryptThenMAC(b"key").encrypt(b"", iv=b"")
        with self.assertRaises(AuthenticationError):
            EncryptThenMAC(b"key").decrypt(b"short")

    def test_gcm_malformed_data(self):
        key, nonce = bytes(16), bytes(12)
        with self.assertRaises(ValueError):
            GCM(key, b"")
        with self.assertRaises(AuthenticationError):
            GCM(key, nonce).decrypt_detached(b"x", b"")
        with self.assertRaises(AuthenticationError):
            GCM(key, nonce).decrypt(b"short")
        with self.assertRaises(AuthenticationError):
            decrypt_data("gcm", b"short", key, None)

    def test_gcm_counter_limit_and_repeated_encryption(self):
        fixed = GCM(bytes(16), bytes(12))
        fixed.encrypt(b"test")
        with self.assertRaises(ValueError):
            fixed.encrypt(b"again")
        automatic = GCM(bytes(16))
        self.assertNotEqual(automatic.encrypt(b"x")[:12], automatic.encrypt(b"x")[:12])
        with patch("cryptocore.modes.gcm.MAX_DATA_SIZE", 1):
            with self.assertRaises(ValueError):
                automatic.encrypt(b"xx")
            with self.assertRaises(ValueError):
                automatic.decrypt_detached(b"xx", bytes(16))

    def test_wrapper_mode_and_iv_errors(self):
        key = bytes(16)
        for operation, args in (
            (encrypt_data, ("etm", b"", key, "01")),
            (decrypt_data, ("etm", b"", key, "01")),
            (encrypt_data, ("invalid", b"", key)),
            (decrypt_data, ("invalid", bytes(16), key, None)),
            (decrypt_data, ("cbc", b"", key, None)),
            (decrypt_data, ("cbc", b"", key, "01")),
        ):
            with self.subTest(args=args), self.assertRaises(ValueError):
                operation(*args)

    def test_cli_invalid_combinations(self):
        common = ["--algorithm", "aes", "--decrypt"]
        for arguments in (
            ["--mode", "cbc"], common + ["--mode", "invalid"], ["--algorithm", "aes", "--mode", "cbc"],
            common + ["--mode", "gcm", "--iv", "01", "--nonce", "01"],
            common + ["--mode", "cbc", "--nonce", "01"], common + ["--mode", "cbc", "--aad", "ab"],
            common + ["--mode", "etm", "--iv", "01"], common + ["--mode", "ecb", "--iv", "01"],
            common + ["--mode", "cbc"],
            ["dgst", "--algorithm", "sha3-256", "--input", "unused", "--hmac", "--key", "ab"],
            ["dgst", "--algorithm", "sha256", "--input", "unused", "--hmac"],
        ):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(arguments)
            self.assertEqual(error.exception.code, 2)

    def test_cli_gcm_explicit_nonce(self):
        key = bytes(32)
        nonce = "01" * 12
        sealed = encrypt_data("gcm", b"test", key, nonce, b"aad")
        self.assertEqual(decrypt_data("gcm", sealed, key, nonce, b"aad"), b"test")
        for invalid in ("01", "gg" * 12):
            with self.assertRaises(ValueError):
                encrypt_data("gcm", b"test", key, invalid)

    def test_derive_binary_output_in_process(self):
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            output = str(Path(directory) / "key")
            args = ["derive", "--password", "pass", "--salt", "abcd", "--iterations", "1", "--output", output]
            self.assertEqual(main(args), 0)
            self.assertEqual(Path(output).stat().st_size, 32)
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main(args), 1)

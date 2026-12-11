"""Проверки CLI в отдельном процессе и ошибки пользовательского ввода."""

import hashlib
import hmac
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from cryptocore.cli import main
from cryptocore.modes import SUPPORTED_MODES


class CliEndToEndTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.source = self.directory / "тест file.bin"
        self.data = b"binary\x00data\xff"
        self.source.write_bytes(self.data)

    def invoke(self, *args, code=0):
        entry = Path(__file__).resolve().parents[1] / "main.py"
        result = subprocess.run(
            [sys.executable, str(entry), *map(str, args)], cwd=self.directory,
            capture_output=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(result.returncode, code, result.stderr)
        return result

    def test_every_mode_with_both_aes_key_sizes(self):
        for mode in SUPPORTED_MODES:
            for size in (16, 32):
                with self.subTest(mode=mode, size=size):
                    key = bytes(range(size)).hex()
                    common = ["--algorithm", "aes", "--mode", mode, "--key", key]
                    if mode in ("gcm", "etm"):
                        common += ["--aad", "ab01"]
                    encrypted = self.directory / "cipher.bin"
                    decoded = self.directory / "decoded.bin"
                    self.invoke(*common, "--encrypt", "--input", self.source, "--output", encrypted)
                    self.invoke(*common, "--decrypt", "--input", encrypted, "--output", decoded)
                    self.assertEqual(decoded.read_bytes(), self.data)

    def test_digest_and_mac(self):
        for algorithm in ("sha256", "sha3-256"):
            result = self.invoke("dgst", "--algorithm", algorithm, "--input", self.source)
            self.assertEqual(result.stdout.strip(), f"{hashlib.new(algorithm, self.data).hexdigest()}  {self.source}")
        tag_file = self.directory / "tag.txt"
        common = ("dgst", "--algorithm", "sha256", "--hmac", "--key", "abcd", "--input", self.source)
        self.invoke(*common, "--output", tag_file)
        self.assertEqual(tag_file.read_text(encoding="utf-8").split()[0],
                         hmac.digest(bytes.fromhex("abcd"), self.data, "sha256").hex())
        self.assertIn("[OK]", self.invoke(*common, "--verify", tag_file).stdout)

    def test_derive_from_file_and_preserve_existing_output(self):
        key_file = self.directory / "key.bin"
        args = ("derive", "--password-file", self.source, "--salt", "abcd", "--iterations", "2",
                "--length", "17", "--output", key_file)
        expected = hashlib.pbkdf2_hmac("sha256", self.data, bytes.fromhex("abcd"), 2, 17)
        self.assertEqual(self.invoke(*args).stdout.strip(), f"{expected.hex()}  abcd")
        self.assertEqual(key_file.read_bytes(), expected)
        self.invoke(*args, code=1)
        self.assertEqual(key_file.read_bytes(), expected)

    def test_cli_random_salts(self):
        salts = set()
        for _ in range(1000):
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["derive", "--password", "пароль", "--iterations", "1"]), 0)
            salt = bytes.fromhex(output.getvalue().split()[1])
            self.assertEqual(len(salt), 16)
            salts.add(salt)
        self.assertEqual(len(salts), 1000)

    def test_invalid_inputs(self):
        args = ("--algorithm", "aes", "--mode", "cbc", "--decrypt", "--input", self.source)
        self.invoke(*args, "--key", "00", code=1)
        self.invoke(*args, "--key", "00" * 16, "--iv", "gg" * 16, code=1)
        self.invoke("derive", "--password", "p", "--salt", "not hex", code=1)
        self.invoke("derive", "--password", "p", "--iterations", "0", code=1)
        self.invoke("derive", "--password", "p", "--length", "0", code=1)
        self.invoke("derive", code=2)

    def test_file_errors_and_denied_write(self):
        common = ["--algorithm", "aes", "--mode", "cbc", "--encrypt", "--key", "ab" * 16]
        self.invoke(*common, "--input", self.directory / "missing", code=1)
        with patch("pathlib.Path.write_bytes", side_effect=PermissionError("denied")):
            with redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(main([*common, "--input", str(self.source)]), 1)
        self.assertIn("denied", errors.getvalue())

    def test_password_buffer_is_cleared_on_success_and_failure(self):
        for error in (None, ValueError("invalid")):
            captured = []

            def derive(password, *_):
                captured.append(password)
                self.assertEqual(password, b"secret")
                if error is not None:
                    raise error
                return bytes(32)

            with patch("cryptocore.cli.pbkdf2_hmac_sha256", side_effect=derive):
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(main(["derive", "--password", "secret"]), int(error is not None))
            self.assertEqual(captured, [bytearray(6)])

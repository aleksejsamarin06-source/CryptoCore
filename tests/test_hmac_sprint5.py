import contextlib
import hashlib
import hmac as standard_hmac
import io
import tempfile
import unittest
from pathlib import Path

from cryptocore.cli import main
from cryptocore.mac import HMAC, hmac_file


class HmacSprint5Tests(unittest.TestCase):
    def test_1_rfc_4231_cases_1_to_4(self):
        vectors = [
            (
                bytes.fromhex("0b" * 20),
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                bytes.fromhex("aa" * 20),
                bytes.fromhex("dd" * 50),
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                bytes(range(1, 26)),
                bytes.fromhex("cd" * 50),
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
        ]

        for index, (key, data, expected) in enumerate(vectors, start=1):
            self.assertEqual(HMAC(key).compute(data), expected, f"RFC 4231 case {index}")

    def test_2_cli_verifies_generated_hmac(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            source = directory / "message.bin"
            mac_file = directory / "message.hmac"
            source.write_bytes(b"authenticated contents")

            generate_code = main([
                "dgst", "--algorithm", "sha256", "--hmac", "--key", "00112233",
                "--input", str(source), "--output", str(mac_file),
            ])
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                verify_code = main([
                    "dgst", "--algorithm", "sha256", "--hmac", "--key", "00112233",
                    "--input", str(source), "--verify", str(mac_file),
                ])

            self.assertEqual(generate_code, 0)
            self.assertEqual(verify_code, 0)
            self.assertIn("[OK] HMAC verification successful", stdout.getvalue())
            self.assertEqual(len(mac_file.read_text(encoding="utf-8").split()[0]), 64)

    def test_3_cli_detects_changed_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            source = directory / "message.bin"
            mac_file = directory / "message.hmac"
            source.write_bytes(b"original")
            main([
                "dgst", "--algorithm", "sha256", "--hmac", "--key", "aabb",
                "--input", str(source), "--output", str(mac_file),
            ])

            source.write_bytes(b"originaL")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = main([
                    "dgst", "--algorithm", "sha256", "--hmac", "--key", "aabb",
                    "--input", str(source), "--verify", str(mac_file),
                ])

            self.assertEqual(code, 1)
            self.assertIn("HMAC verification failed", stderr.getvalue())

    def test_4_cli_detects_wrong_key_for_unchanged_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            source = directory / "message.bin"
            mac_file = directory / "message.hmac"
            source.write_bytes(b"unchanged message")
            main([
                "dgst", "--algorithm", "sha256", "--hmac", "--key", "aabb",
                "--input", str(source), "--output", str(mac_file),
            ])

            with contextlib.redirect_stderr(io.StringIO()):
                code = main([
                    "dgst", "--algorithm", "sha256", "--hmac", "--key", "ccdd",
                    "--input", str(source), "--verify", str(mac_file),
                ])

            self.assertEqual(code, 1)

    def test_5_short_exact_and_long_keys(self):
        message = b"message"
        for size in (16, 64, 100):
            with self.subTest(size=size):
                key = b"k" * size
                expected = standard_hmac.new(key, message, hashlib.sha256).hexdigest()
                self.assertEqual(HMAC(key).compute(message), expected)

    def test_6_empty_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "empty.bin"
            path.write_bytes(b"")
            key = b"empty-file-key"
            expected = standard_hmac.new(key, b"", hashlib.sha256).hexdigest()
            self.assertEqual(hmac_file(key, str(path)), expected)

    def test_7_large_file_is_read_in_chunks(self):
        key = b"large-file-key"
        chunk = bytes(range(256)) * 32
        repeats = 512
        expected = standard_hmac.new(key, digestmod=hashlib.sha256)

        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "large.bin"
            with path.open("wb") as output:
                for _ in range(repeats):
                    output.write(chunk)
                    expected.update(chunk)

            self.assertEqual(path.stat().st_size, 4 * 1024 * 1024)
            self.assertEqual(hmac_file(key, str(path)), expected.hexdigest())

    def test_streaming_updates_match_single_update(self):
        expected = HMAC(b"key").compute(b"first second third")
        streamed = HMAC(b"key")
        streamed.update(b"first ")
        streamed.update(b"second ")
        streamed.update(b"third")
        self.assertEqual(streamed.hexdigest(), expected)


if __name__ == "__main__":
    unittest.main()

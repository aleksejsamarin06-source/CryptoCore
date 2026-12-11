import contextlib
import io
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from Crypto.Cipher import AES

from cryptocore.aead import EncryptThenMAC
from cryptocore.cli import main
from cryptocore.modes.gcm import AuthenticationError, GCM


class GcmSprint6Tests(unittest.TestCase):
    def test_1_nist_sp_800_38d_vectors(self):
        empty_gcm = GCM(bytes(16), bytes(12))
        ciphertext, tag = empty_gcm.encrypt_detached(b"")
        self.assertEqual(ciphertext, b"")
        self.assertEqual(tag.hex(), "58e2fccefa7e3061367f1d57a4e7455a")

        block_gcm = GCM(bytes(16), bytes(12))
        ciphertext, tag = block_gcm.encrypt_detached(bytes(16))
        self.assertEqual(ciphertext.hex(), "0388dace60b6a392f328c2b971b2fe78")
        self.assertEqual(tag.hex(), "ab6e47d42cec13bdf53a67b21257bddf")

        key = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
        nonce = bytes.fromhex("cafebabefacedbaddecaf888")
        plaintext = bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39"
        )
        aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        expected_ciphertext = bytes.fromhex(
            "42831ec2217774244b7221b784d0d49c"
            "e3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa05"
            "1ba30b396a0aac973d58e091"
        )
        aad_gcm = GCM(key, nonce)
        ciphertext, tag = aad_gcm.encrypt_detached(plaintext, aad)
        self.assertEqual(ciphertext, expected_ciphertext)
        self.assertEqual(tag.hex(), "5bc94fbc3221a5db94fae95ae7121a47")
        self.assertEqual(aad_gcm.decrypt_detached(ciphertext, tag, aad), plaintext)

    def test_2_encrypt_decrypt_round_trip_with_same_aad(self):
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        plaintext = b"round-trip plaintext of arbitrary length"
        aad = b"authenticated metadata"
        encrypted = GCM(key).encrypt(plaintext, aad)
        nonce = encrypted[:12]
        self.assertEqual(GCM(key, nonce).decrypt(encrypted, aad), plaintext)

    def test_3_wrong_aad_causes_authentication_failure(self):
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        gcm = GCM(key, bytes(12))
        encrypted = gcm.encrypt(b"secret message", b"correct aad")
        with self.assertRaises(AuthenticationError):
            GCM(key, bytes(12)).decrypt(encrypted, b"wrong aad")

    def test_4_ciphertext_and_tag_tampering_are_detected(self):
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        encrypted = GCM(key, bytes(12)).encrypt(b"secret message", b"aad")

        for position in (12, len(encrypted) - 1):
            tampered = bytearray(encrypted)
            tampered[position] ^= 1
            with self.subTest(position=position):
                with self.assertRaises(AuthenticationError):
                    GCM(key, bytes(12)).decrypt(bytes(tampered), b"aad")

    def test_5_random_nonce_is_unique_for_1000_encryptions(self):
        key = bytes(16)
        nonces = {GCM(key).encrypt(b"nonce test")[:12] for _ in range(1000)}
        self.assertEqual(len(nonces), 1000)

    def test_6_empty_aad(self):
        key = bytes.fromhex("102030405060708090a0b0c0d0e0f000")
        gcm = GCM(key)
        encrypted = gcm.encrypt(b"payload", b"")
        self.assertEqual(gcm.decrypt(encrypted, b""), b"payload")

    def test_7_large_aad(self):
        key = bytes.fromhex("102030405060708090a0b0c0d0e0f000")
        aad = b"A" * (1024 * 1024)
        gcm = GCM(key)
        encrypted = gcm.encrypt(b"payload", aad)
        self.assertEqual(gcm.decrypt(encrypted, aad), b"payload")

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL не найден в PATH")
    def test_8_openssl_gcm_compatibility_when_enc_supports_aead(self):
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        nonce = bytes.fromhex("0102030405060708090a0b0c")
        plaintext = b"OpenSSL GCM compatibility"
        expected_ciphertext, expected_tag = GCM(key, nonce).encrypt_detached(plaintext)

        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            source = directory / "plain.bin"
            encrypted = directory / "openssl-gcm.bin"
            source.write_bytes(plaintext)
            result = subprocess.run(
                [
                    "openssl", "enc", "-aes-128-gcm", "-e",
                    "-K", key.hex(), "-iv", nonce.hex(),
                    "-in", str(source), "-out", str(encrypted),
                ],
                capture_output=True,
                text=True,
            )

            if result.returncode != 0 and "AEAD ciphers not supported" in result.stderr:
                self.skipTest("openssl enc не поддерживает AEAD/GCM в этой версии")

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(encrypted.read_bytes(), expected_ciphertext + expected_tag)

    def test_9_encrypt_then_mac_authentication(self):
        aead = EncryptThenMAC(b"master key material", "ctr")
        encrypted = aead.encrypt(b"protected", b"metadata")
        self.assertNotEqual(aead.encryption_key, aead.mac_key[:16])
        self.assertEqual(aead.decrypt(encrypted, b"metadata"), b"protected")

        tampered = bytearray(encrypted)
        tampered[20] ^= 1
        with self.assertRaises(AuthenticationError):
            aead.decrypt(bytes(tampered), b"metadata")
        with self.assertRaises(AuthenticationError):
            aead.decrypt(encrypted, b"other metadata")

    def test_non_96_bit_nonce_matches_reference_implementation(self):
        key = bytes(16)
        nonce = bytes.fromhex("0102030405060708")
        aad = b"aad"
        plaintext = b"message"
        ciphertext, tag = GCM(key, nonce).encrypt_detached(plaintext, aad)

        reference = AES.new(key, AES.MODE_GCM, nonce=nonce)
        reference.update(aad)
        reference_ciphertext, reference_tag = reference.encrypt_and_digest(plaintext)
        self.assertEqual(ciphertext, reference_ciphertext)
        self.assertEqual(tag, reference_tag)


class AeadCliTests(unittest.TestCase):
    KEY = "00112233445566778899aabbccddeeff"

    def test_gcm_cli_failure_does_not_create_plaintext(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            source = directory / "plain.bin"
            encrypted = directory / "cipher.bin"
            decrypted = directory / "decoded.bin"
            failed_output = directory / "must-not-exist.bin"
            source.write_bytes(b"GCM file payload")

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([
                    "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", self.KEY,
                    "--aad", "aabb", "--input", str(source), "--output", str(encrypted),
                ]), 0)
                self.assertEqual(main([
                    "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", self.KEY,
                    "--aad", "aabb", "--input", str(encrypted), "--output", str(decrypted),
                ]), 0)

            self.assertEqual(decrypted.read_bytes(), source.read_bytes())

            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = main([
                    "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", self.KEY,
                    "--aad", "00", "--input", str(encrypted), "--output", str(failed_output),
                ])

            self.assertEqual(code, 1)
            self.assertIn("Authentication failed", stderr.getvalue())
            self.assertFalse(failed_output.exists())

    def test_gcm_cli_tampering_does_not_create_plaintext(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            source = directory / "plain.bin"
            encrypted = directory / "cipher.bin"
            failed_output = directory / "must-not-exist.bin"
            source.write_bytes(b"GCM tampering test")

            with contextlib.redirect_stdout(io.StringIO()):
                main([
                    "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", self.KEY,
                    "--aad", "aabb", "--input", str(source), "--output", str(encrypted),
                ])
            tampered = bytearray(encrypted.read_bytes())
            tampered[12] ^= 1
            encrypted.write_bytes(tampered)

            with contextlib.redirect_stderr(io.StringIO()):
                code = main([
                    "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", self.KEY,
                    "--aad", "aabb", "--input", str(encrypted), "--output", str(failed_output),
                ])

            self.assertEqual(code, 1)
            self.assertFalse(failed_output.exists())

    def test_etm_cli_round_trip(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            source = directory / "plain.bin"
            encrypted = directory / "cipher.etm"
            decrypted = directory / "decoded.bin"
            source.write_bytes(b"Encrypt-then-MAC CLI payload")

            with contextlib.redirect_stdout(io.StringIO()):
                encrypt_code = main([
                    "--algorithm", "aes", "--mode", "etm", "--encrypt", "--key", self.KEY,
                    "--aad", "aabbcc", "--input", str(source), "--output", str(encrypted),
                ])
                decrypt_code = main([
                    "--algorithm", "aes", "--mode", "etm", "--decrypt", "--key", self.KEY,
                    "--aad", "aabbcc", "--input", str(encrypted), "--output", str(decrypted),
                ])

            self.assertEqual(encrypt_code, 0)
            self.assertEqual(decrypt_code, 0)
            self.assertEqual(decrypted.read_bytes(), source.read_bytes())
            self.assertEqual(len(encrypted.read_bytes()), 16 + len(source.read_bytes()) + 32)

    def test_etm_cli_rejects_tampering_without_output(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            source = directory / "plain.bin"
            encrypted = directory / "cipher.etm"
            failed_output = directory / "must-not-exist.bin"
            source.write_bytes(b"protected CLI data")

            with contextlib.redirect_stdout(io.StringIO()):
                main([
                    "--algorithm", "aes", "--mode", "etm", "--encrypt", "--key", self.KEY,
                    "--aad", "aabb", "--input", str(source), "--output", str(encrypted),
                ])
            tampered = bytearray(encrypted.read_bytes())
            tampered[16] ^= 1
            encrypted.write_bytes(tampered)

            with contextlib.redirect_stderr(io.StringIO()):
                code = main([
                    "--algorithm", "aes", "--mode", "etm", "--decrypt", "--key", self.KEY,
                    "--aad", "aabb", "--input", str(encrypted), "--output", str(failed_output),
                ])

            self.assertEqual(code, 1)
            self.assertFalse(failed_output.exists())


if __name__ == "__main__":
    unittest.main()

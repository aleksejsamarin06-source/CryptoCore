"""Контрольные векторы NIST SP 800-38A, приложение F."""

import unittest

from cryptocore.modes import (
    decrypt_cbc, decrypt_cfb, decrypt_ctr, decrypt_ecb, decrypt_ofb,
    encrypt_cbc, encrypt_cfb, encrypt_ctr, encrypt_ecb, encrypt_ofb,
)


class AesKnownAnswerTests(unittest.TestCase):
    def test_nist_sp_800_38a(self):
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        data = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        counter = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        vectors = (
            (encrypt_ecb, decrypt_ecb, (), "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"),
            (encrypt_cbc, decrypt_cbc, (iv,), "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"),
            (encrypt_cfb, decrypt_cfb, (iv,), "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"),
            (encrypt_ofb, decrypt_ofb, (iv,), "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825"),
            (encrypt_ctr, decrypt_ctr, (counter,), "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"),
        )
        for encrypt, decrypt, parameters, expected in vectors:
            with self.subTest(mode=encrypt.__name__):
                result = encrypt(data, key, *parameters)
                self.assertEqual(result[:len(data)], bytes.fromhex(expected))
                self.assertEqual(decrypt(result, key, *parameters), data)

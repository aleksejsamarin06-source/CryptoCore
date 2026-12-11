"""Эталонный AES-GCM через OpenSSL EVP для интеграционных тестов."""

import ctypes as c
from ctypes.util import find_library
from pathlib import Path
from shutil import which


def load_libcrypto() -> c.CDLL:
    """Найти libcrypto рядом с openssl либо среди системных библиотек."""
    executable = which("openssl")
    candidates = []
    if executable:
        candidates.extend(sorted(Path(executable).parent.glob("libcrypto*.dll"), reverse=True))
    library = find_library("crypto")
    if library:
        candidates.append(library)
    for candidate in candidates:
        try:
            lib = c.CDLL(str(candidate))
        except OSError:
            continue
        if hasattr(lib, "EVP_aes_128_gcm"):
            return lib
    raise OSError("Библиотека OpenSSL libcrypto с EVP AES-GCM недоступна")


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Получить от OpenSSL шифртекст и тег для 12-байтного nonce."""
    lib = load_libcrypto()
    pointer, integer, count = c.c_void_p, c.c_int, c.POINTER(c.c_int)
    functions = {
        "EVP_CIPHER_CTX_new": (pointer, []),
        "EVP_CIPHER_CTX_free": (None, [pointer]),
        f"EVP_aes_{len(key) * 8}_gcm": (pointer, []),
        "EVP_EncryptInit_ex": (integer, [pointer, pointer, pointer, c.c_char_p, c.c_char_p]),
        "EVP_EncryptUpdate": (integer, [pointer, pointer, count, c.c_char_p, integer]),
        "EVP_EncryptFinal_ex": (integer, [pointer, pointer, count]),
        "EVP_CIPHER_CTX_ctrl": (integer, [pointer, integer, integer, pointer]),
    }
    for name, (result_type, argument_types) in functions.items():
        function = getattr(lib, name)
        function.restype = result_type
        function.argtypes = argument_types

    def checked(status: int) -> None:
        if status != 1:
            raise RuntimeError("OpenSSL EVP не выполнил операцию AES-GCM")

    context = lib.EVP_CIPHER_CTX_new()
    if not context:
        raise RuntimeError("Не удалось создать контекст OpenSSL EVP")
    try:
        cipher = getattr(lib, f"EVP_aes_{len(key) * 8}_gcm")()
        checked(lib.EVP_EncryptInit_ex(context, cipher, None, key, nonce))
        written = c.c_int()
        checked(lib.EVP_EncryptUpdate(context, None, c.byref(written), aad, len(aad)))
        output = c.create_string_buffer(len(plaintext) + 16)
        checked(lib.EVP_EncryptUpdate(context, output, c.byref(written), plaintext, len(plaintext)))
        final = c.c_int()
        checked(lib.EVP_EncryptFinal_ex(context, c.byref(output, written.value), c.byref(final)))
        tag = c.create_string_buffer(16)
        checked(lib.EVP_CIPHER_CTX_ctrl(context, 0x10, len(tag), tag))  # EVP_CTRL_AEAD_GET_TAG
        return output.raw[:written.value + final.value], tag.raw
    finally:
        lib.EVP_CIPHER_CTX_free(context)

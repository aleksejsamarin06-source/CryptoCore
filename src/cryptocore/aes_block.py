from Crypto.Cipher import AES

from cryptocore.padding import BLOCK_SIZE

KEY_SIZES = (16, 32)


def check_key(key: bytes) -> None:
    """Проверить размер ключа AES-128 или AES-256."""
    if len(key) not in KEY_SIZES:
        raise ValueError("Ключ AES должен быть длиной 16 или 32 байта")


def encrypt_block(block: bytes, key: bytes) -> bytes:
    """Зашифровать один 16-байтный блок AES."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("Блок должен быть длиной 16 байт")
    check_key(key)
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(block)


def decrypt_block(block: bytes, key: bytes) -> bytes:
    """Расшифровать один 16-байтный блок AES."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("Блок должен быть длиной 16 байт")
    check_key(key)
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.decrypt(block)

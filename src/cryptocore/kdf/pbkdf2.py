"""PBKDF2 с HMAC-SHA-256 по RFC 8018 (ранее RFC 2898)."""

from cryptocore.mac import HMAC


def pbkdf2_hmac_sha256(password: bytes | bytearray, salt: bytes, iterations: int, dklen: int) -> bytes:
    """Вернуть dklen байт, применяя HMAC-SHA-256 iterations раз на блок."""
    digest_size = HMAC.digest_size
    if iterations < 1:
        raise ValueError("Число итераций должно быть положительным")
    if not 1 <= dklen <= ((1 << 32) - 1) * digest_size:
        raise ValueError("Недопустимая длина ключа PBKDF2")

    prf = HMAC(password).compute_digest
    blocks = (dklen + digest_size - 1) // digest_size
    result = bytearray()
    for index in range(1, blocks + 1):
        previous = prf(salt + index.to_bytes(4, "big"))
        accumulator = int.from_bytes(previous, "big")
        for _ in range(1, iterations):
            previous = prf(previous)
            accumulator ^= int.from_bytes(previous, "big")
        result.extend(accumulator.to_bytes(digest_size, "big"))
    return bytes(result[:dklen])

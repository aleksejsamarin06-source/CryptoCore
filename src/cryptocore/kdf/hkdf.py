"""Контекстная иерархия ключей на основе HMAC и счётчика."""

from cryptocore.mac import HMAC


def derive_key(master_key: bytes, context: str, length: int = 32) -> bytes:
    """Вывести ключ для назначения context из готового мастер-ключа."""
    if not master_key or not context:
        raise ValueError("Мастер-ключ и контекст должны быть непустыми")
    if not 1 <= length <= ((1 << 32) - 1) * HMAC.digest_size:
        raise ValueError("Недопустимая длина дочернего ключа")

    label = context.encode("utf-8")
    prf = HMAC(master_key).compute_digest
    blocks = (length + HMAC.digest_size - 1) // HMAC.digest_size
    result = b"".join(prf(label + index.to_bytes(4, "big")) for index in range(1, blocks + 1))
    return result[:length]

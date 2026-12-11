import hashlib


def sha3_256_hex(data: bytes) -> str:
    """Вернуть дайджест SHA3-256 в hex."""
    return hashlib.sha3_256(data).hexdigest()

from cryptocore.padding import BLOCK_SIZE


def split_blocks(data: bytes, block_size: int = BLOCK_SIZE) -> list[bytes]:
    """Разбить данные на блоки с возможным коротким хвостом."""
    return [data[i:i + block_size] for i in range(0, len(data), block_size)]


def xor_bytes(first: bytes, second: bytes) -> bytes:
    """Вычислить XOR пар байтов по длине короткого операнда."""
    return bytes(a ^ b for a, b in zip(first, second))

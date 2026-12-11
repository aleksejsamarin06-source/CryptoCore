from pathlib import Path

from cryptocore.hash.sha256 import SHA256

BLOCK_SIZE = 64
CHUNK_SIZE = 8192


class HMAC:
    """Потоковая реализация HMAC-SHA-256 по RFC 2104."""

    block_size = BLOCK_SIZE
    digest_size = 32

    def __init__(self, key: bytes, hash_function: str = "sha256"):
        if hash_function != "sha256":
            raise ValueError("HMAC в CryptoCore поддерживает только sha256")

        normalized_key = self._process_key(bytes(key))
        ipad = bytes(value ^ 0x36 for value in normalized_key)
        opad = bytes(value ^ 0x5C for value in normalized_key)
        self._inner_seed = SHA256()
        self._inner_seed.update(ipad)
        self._outer_seed = SHA256()
        self._outer_seed.update(opad)
        self._inner = self._inner_seed.copy()

    @staticmethod
    def _process_key(key: bytes) -> bytes:
        if len(key) > BLOCK_SIZE:
            hasher = SHA256()
            hasher.update(key)
            key = hasher.digest()
        return key.ljust(BLOCK_SIZE, b"\x00")

    def update(self, data: bytes) -> None:
        """Добавить данные к аутентифицируемому сообщению."""
        self._inner.update(bytes(data))

    def digest(self) -> bytes:
        """Вернуть тег для данных, переданных через update."""
        return self._finish(self._inner)

    def _finish(self, inner: SHA256) -> bytes:
        outer = self._outer_seed.copy()
        outer.update(inner.digest())
        return outer.digest()

    def hexdigest(self) -> str:
        """Вернуть hex-тег накопленного сообщения."""
        return self.digest().hex()

    def compute(self, message: bytes) -> str:
        """Вычислить hex-тег отдельного сообщения."""
        return self.compute_digest(message).hex()

    def compute_digest(self, message: bytes) -> bytes:
        """Вычислить бинарный тег, повторно используя подготовленные состояния."""
        inner = self._inner_seed.copy()
        inner.update(message)
        return self._finish(inner)


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """Вернуть двоичный тег HMAC-SHA-256."""
    mac = HMAC(key)
    mac.update(message)
    return mac.digest()


def hmac_file(key: bytes, input_path: str) -> str:
    """Вычислить HMAC файла порциями и вернуть тег в hex."""
    mac = HMAC(key)
    path = Path(input_path)

    try:
        with path.open("rb") as file:
            while chunk := file.read(CHUNK_SIZE):
                mac.update(chunk)
    except OSError as error:
        raise OSError(f"Не удалось прочитать файл '{input_path}': {error}") from error

    return mac.hexdigest()

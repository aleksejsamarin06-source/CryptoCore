import os
from pathlib import Path
from typing import BinaryIO


def open_private_key_file(path: str) -> BinaryIO:
    """Создать новый двоичный файл, доступный владельцу на POSIX."""
    def private_opener(name: str, flags: int) -> int:
        return os.open(name, flags, 0o600)

    return open(path, "xb", opener=private_opener)


def read_file(path: str) -> bytes:
    """Прочитать содержимое двоичного файла."""
    try:
        return Path(path).read_bytes()
    except OSError as error:
        raise OSError(f"Не удалось прочитать файл '{path}': {error}") from error


def write_file(path: str, data: bytes) -> None:
    """Записать двоичные данные, заменяя содержимое файла."""
    try:
        Path(path).write_bytes(data)
    except OSError as error:
        raise OSError(f"Не удалось записать файл '{path}': {error}") from error

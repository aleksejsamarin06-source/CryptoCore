"""Опциональная проверка потокового хеширования файла больше 1 ГиБ."""

import hashlib
import os
import tempfile
import tracemalloc
import unittest
from pathlib import Path

from cryptocore.hash import hash_file


@unittest.skipUnless(os.environ.get("CRYPTOCORE_LARGE_FILE_TEST") == "1", "включите CRYPTOCORE_LARGE_FILE_TEST=1")
class LargeFileTests(unittest.TestCase):
    def test_sha3_streams_file_over_one_gib(self):
        size = (1 << 30) + 1
        reference = hashlib.sha3_256()
        chunk = bytes(1 << 20)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.bin"
            with path.open("wb") as file:
                file.truncate(size)
            for _ in range(size // len(chunk)):
                reference.update(chunk)
            reference.update(b"\x00")
            tracemalloc.start()
            try:
                actual = hash_file("sha3-256", str(path))
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
        self.assertEqual(actual, reference.hexdigest())
        self.assertLess(peak, 4 << 20)

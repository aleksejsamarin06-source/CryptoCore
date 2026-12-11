"""Запустить все тесты CryptoCore одной командой."""

import sys
import unittest
from pathlib import Path


def main() -> int:
    """Запустить discovery из корня проекта и вернуть код завершения."""
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root / "src"), str(root)]
    suite = unittest.defaultTestLoader.discover(str(root / "tests"), top_level_dir=str(root))
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())

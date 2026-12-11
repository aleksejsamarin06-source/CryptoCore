"""Измерить скорость AES, хешей и PBKDF2 на локальной машине."""

import argparse
import platform
import sys
from pathlib import Path
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cryptocore.hash import sha256_hex, sha3_256_hex
from cryptocore.kdf import pbkdf2_hmac_sha256
from cryptocore.modes import decrypt_ctr, encrypt_ctr


def main() -> None:
    """Напечатать длительность и пропускную способность операций."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, nargs="+", default=[10_000, 100_000, 1_000_000])
    args = parser.parse_args()
    print(f"{platform.platform()} / Python {platform.python_version()}", flush=True)
    data = bytes(1 << 20)
    key, iv = bytes(16), bytes(16)
    start = perf_counter()
    encrypted = encrypt_ctr(data, key, iv)
    print(f"AES-128-CTR зашифрование: {1 / (perf_counter() - start):.2f} МиБ/с", flush=True)
    start = perf_counter()
    decoded = decrypt_ctr(encrypted, key, iv)
    elapsed = perf_counter() - start
    assert decoded == data
    print(f"AES-128-CTR расшифрование: {1 / elapsed:.2f} МиБ/с", flush=True)
    for hash_function in (sha256_hex, sha3_256_hex):
        start = perf_counter()
        hash_function(data)
        print(f"{hash_function.__name__}: {1 / (perf_counter() - start):.2f} МиБ/с", flush=True)
    for iterations in args.iterations:
        start = perf_counter()
        pbkdf2_hmac_sha256(b"benchmark", bytes(16), iterations, 32)
        print(f"PBKDF2 {iterations}: {perf_counter() - start:.3f} с", flush=True)


if __name__ == "__main__":
    main()

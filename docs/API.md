# API CryptoCore 0.8.0

Требуется Python ≥ 3.10. Ключи AES длиной 16 байт и файлы из предыдущих спринтов поддерживаются. Для AES-256 передайте 32 байта. Размер блока во всех вариантах составляет 16 байт. API работает с двоичными данными, а CLI переводит hex в байты.

## `cryptocore.aes_block`

| Сигнатура | Назначение, результат и ошибки |
| --- | --- |
| `check_key(key: bytes) -> None` | Проверяет длину ключа. `ValueError` для длины, отличной от 16 или 32 байт. |
| `encrypt_block(block: bytes, key: bytes) -> bytes` | Шифрует один блок. Возвращает 16 байт. `ValueError` при неверной длине блока или ключа. |
| `decrypt_block(block: bytes, key: bytes) -> bytes` | Обратная операция с такими же ограничениями. |

```python
from cryptocore.aes_block import encrypt_block, decrypt_block

encrypted = encrypt_block(bytes(16), key)
assert decrypt_block(encrypted, key) == bytes(16)
```

## `cryptocore.modes`

Модули `ecb`, `cbc`, `cfb`, `ofb`, `ctr` экспортируют функции ниже. Все возвращают байты, принимают ключ 16 или 32 байта и поднимают `ValueError` на некорректной длине IV, ключа или шифртекста. Непустой IV также должен иметь длину ровно 16 байт. Шифртекст потоковых режимов должен содержать хотя бы один байт при расшифровании.

| Сигнатуры | Обработка |
| --- | --- |
| `encrypt_ecb(data: bytes, key: bytes) -> bytes`, `decrypt_ecb(data: bytes, key: bytes) -> bytes` | Шифрование с PKCS#7 и снятие padding при расшифровании. |
| `encrypt_cbc(data: bytes, key: bytes, iv: bytes) -> bytes`, `decrypt_cbc(data: bytes, key: bytes, iv: bytes) -> bytes` | CBC с PKCS#7. |
| `encrypt_cfb(data: bytes, key: bytes, iv: bytes) -> bytes`, `decrypt_cfb(data: bytes, key: bytes, iv: bytes) -> bytes` | CFB с сегментами 128 бит. |
| `encrypt_ofb(data: bytes, key: bytes, iv: bytes) -> bytes`, `decrypt_ofb(data: bytes, key: bytes, iv: bytes) -> bytes` | OFB без padding. |
| `encrypt_ctr(data: bytes, key: bytes, iv: bytes) -> bytes`, `decrypt_ctr(data: bytes, key: bytes, iv: bytes) -> bytes` | CTR с начальным 128-битным счётчиком в big-endian. |
| `stream.check_stream_mode_input(data: bytes, iv: bytes) -> None` | Проверяет непустой шифртекст и длину IV. `ValueError` при ошибке. |

Например, `decrypt_cbc(encrypt_cbc(b"data", key, iv), key, iv)` возвращает `b"data"`. Эти режимы не обеспечивают целостность. Используйте свежие IV и не повторяйте счётчики CTR.

### `cryptocore.modes.gcm`

- `AuthenticationError(ValueError)` сигнализирует о сбое проверки тега или повреждённом формате.
- `GCM(key: bytes, nonce: bytes | None = None)` создаёт объект. Переданный nonce должен быть непустым. `None` использует случайные 12 байт. `ValueError` при неверной длине ключа или пустом nonce. При автоматическом nonce каждое новое шифрование получает свежее значение. При явном nonce повторное шифрование экземпляром вызывает `ValueError`.
- `encrypt(plaintext: bytes, aad: bytes = b"") -> bytes` возвращает пакет nonce ∥ шифртекст ∥ тег. `encrypt_detached(plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]` возвращает шифртекст и 16-байтный тег. Текущий nonce доступен в `gcm.nonce`.
- `decrypt(data: bytes, aad: bytes = b"") -> bytes` проверяет пакет с nonce экземпляра. `decrypt_detached(ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes` принимает тег отдельно. Оба возвращают открытый текст после проверки или поднимают `AuthenticationError`. Данные свыше предела GCM `(2**32 - 2) * 16` байт вызывают `ValueError`.

```python
from cryptocore.modes import GCM

package = GCM(key).encrypt(b"data", b"v1")
assert GCM(key, package[:12]).decrypt(package, b"v1") == b"data"
```

Храните AAD отдельно. Никогда не повторяйте nonce с одним ключом между экземплярами.

## `cryptocore.aead`

- `EncryptThenMAC(master_key: bytes, mode: str = "ctr", *, encryption_key_size: int = 16)` выводит два ключа из непустого мастер-ключа. Допустимы режимы `ctr`, `cbc`, `cfb`, `ofb` и размеры ключа 16 или 32 байта. Неверные параметры вызывают `ValueError`. Значение по умолчанию сохраняет формат старого API.
- `EncryptThenMAC.from_keys(encryption_key: bytes, mac_key: bytes, mode: str = "ctr") -> EncryptThenMAC` принимает готовые ключи. Ключ AES содержит 16 или 32 байта, ключ MAC непустой. При ошибке — `ValueError`.
- `encrypt(plaintext: bytes, aad: bytes = b"", iv: bytes | None = None) -> bytes` возвращает IV ∥ шифртекст ∥ тег HMAC. Случайный IV генерируется при `None`. `ValueError` при длине IV, отличной от 16 байт.
- `decrypt(data: bytes, aad: bytes = b"") -> bytes` проверяет тег до расшифрования и возвращает данные. `AuthenticationError` при несовпадении тега или слишком коротком пакете.
- `encrypt_then_mac(plaintext: bytes, encryption_key: bytes, mac_key: bytes, aad: bytes = b"", iv: bytes | None = None, mode: str = "ctr") -> bytes` и `decrypt_then_verify(data: bytes, encryption_key: bytes, mac_key: bytes, aad: bytes = b"", mode: str = "ctr") -> bytes` — обёртки с готовыми ключами и теми же проверками.

Пример: `scheme = EncryptThenMAC(master_key)`, `package = scheme.encrypt(b"data", b"v1")`, `scheme.decrypt(package, b"v1")`. Используйте отдельные ключи, согласуйте режим и длину ключа между сторонами. Формат совместимости предполагает, что из протокола известна длина AAD.

## `cryptocore.hash`

- `sha256_hex(data: bytes) -> str` и `sha3_256_hex(data: bytes) -> str` возвращают 64 hex-символа для входных байтов. Например, `sha256_hex(b"abc")`.
- `hash_file(algorithm: str, input_path: str) -> str` читает файл порциями. Допустимы `sha256` и `sha3-256`. Ошибки: `ValueError` для алгоритма, `OSError` при чтении.
- `SHA256()` создаёт потоковый хешер. `update(data: bytes) -> None` добавляет данные. `digest() -> bytes` и `hexdigest() -> str` возвращают 32 байта или hex без сброса состояния. `copy() -> SHA256` копирует состояние. Для низкоуровневой диагностики `process_block(block: bytes) -> None` обрабатывает один блок 64 байта напрямую и не обновляет общий счётчик. Для блока неверного размера возникает `struct.error`.
- `sha256.rotate_right(value: int, bits: int) -> int` циклически сдвигает 32-битное слово вправо на 0–32 бита. Сдвиг вне диапазона вызывает `ValueError`.

Например, `sha = SHA256(); sha.update(b"abc"); sha.hexdigest()`. Обычный хеш сверяйте с дайджестом из доверенного источника.

## `cryptocore.mac`

- `HMAC(key: bytes, hash_function: str = "sha256")` создаёт потоковый HMAC. Неизвестный алгоритм вызывает `ValueError`. Длинные ключи хешируются перед дополнением до блока SHA-256.
- `update(data: bytes) -> None`, `digest() -> bytes`, `hexdigest() -> str` добавляют байты и возвращают тег длиной 32 байта или 64 hex-символа. `compute(message: bytes) -> str` и `compute_digest(message: bytes) -> bytes` вычисляют тег отдельного сообщения независимо от накопленных данных.
- `hmac_sha256(key: bytes, message: bytes) -> bytes` возвращает двоичный тег. `hmac_file(key: bytes, input_path: str) -> str` читает двоичный файл блоками и возвращает тег в hex. При ошибке чтения — `OSError`.

Пример: `hmac_sha256(mac_key, b"message")`. Сравнивайте теги через `secrets.compare_digest`. CMAC в поставку не входит.

## `cryptocore.kdf`

- `pbkdf2_hmac_sha256(password: bytes | bytearray, salt: bytes, iterations: int, dklen: int) -> bytes` возвращает ключ из `dklen` байт. `iterations` — положительное целое, длина от 1 до `(2**32 - 1) * 32`. Ошибка диапазона — `ValueError`. Например, `pbkdf2_hmac_sha256(password, salt, 100_000, 32)`.
- `derive_key(master_key: bytes, context: str, length: int = 32) -> bytes` последовательно вычисляет HMAC от UTF-8-контекста и 32-битного счётчика, начиная с 1. Контекст и мастер-ключ непустые. Диапазон длины как у PBKDF2. Ошибка параметров — `ValueError`. Например, `derive_key(master_key, "authentication", 32)`. Схема представляет собой счетчиковый вывод, с форматом RFC 5869 HKDF несовместима.

Для паролей используйте PBKDF2 со свежей случайной солью. Для иерархии пользуйтесь уже готовым секретным ключом и отдельной меткой на каждое назначение.

## Служебные модули

| Сигнатура | Результат и ошибки |
| --- | --- |
| `csprng.generate_random_bytes(num_bytes: int) -> bytes` | Возвращает указанное положительное число байт из генератора ОС. `ValueError` при неположительном размере, `OSError` при сбое ОС. Например, `generate_random_bytes(16)`. |
| `bytes_utils.split_blocks(data: bytes, block_size: int = 16) -> list[bytes]` | Делит на блоки, оставляя короткий хвост. Размер должен быть положительным. Например, `split_blocks(b"abc", 2)` возвращает `[b"ab", b"c"]`. |
| `bytes_utils.xor_bytes(first: bytes, second: bytes) -> bytes` | XOR пар байтов по длине короткого операнда. Например, `xor_bytes(b"a", b"a")` возвращает нулевой байт. |
| `padding.add_pkcs7_padding(data: bytes, block_size: int = 16) -> bytes` | Дополняет до кратного размера, допустимый размер 1–255 байт. Например, `add_pkcs7_padding(b"a", 2)`. |
| `padding.remove_pkcs7_padding(data: bytes, block_size: int = 16) -> bytes` | Убирает PKCS#7. `ValueError` при ошибке длины или padding. Например, `remove_pkcs7_padding(b"a\\x01", 2)`. |
| `file_io.read_file(path: str) -> bytes`, `file_io.write_file(path: str, data: bytes) -> None` | Читают и пишут двоичные файлы. `OSError` при сбое файловой системы. Запись заменяет содержимое. |
| `file_io.open_private_key_file(path: str) -> BinaryIO` | Создаёт новый файл, возвращает открытый поток. `FileExistsError` для существующего файла, `OSError` при других сбоях. Используйте `with`. |
| `cli.main(argv: list[str] \| None = None) -> int` | Запускает CLI. Возвращает 0/1 по результату, ошибки аргументов дают `SystemExit(2)`. Например, `main(["dgst", "--algorithm", "sha256", "--input", "data.bin"])`. Остальные функции модуля обслуживают парсер и подготовку данных. |

```mermaid
flowchart LR
  CLI --> KDF --> HMAC --> SHA256
  CLI --> ETM --> HMAC
  CLI --> GCM --> AES
  ETM --> Modes --> AES
  CLI --> Hash
  CLI --> CSPRNG
  GCM --> CSPRNG
  ETM --> CSPRNG
```

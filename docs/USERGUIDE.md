# Руководство пользователя CryptoCore

## Установка

Требуется Python 3.10 или новее. Откройте терминал в каталоге проекта.

Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\cryptocore.exe --help
```

Linux и macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
cryptocore --help
```

Далее примеры используют `cryptocore`. В PowerShell активируйте окружение или подставьте полный путь к `cryptocore.exe`. После установки зависимостей доступен также запуск `python main.py`.

## Шифрование файлов

`--key` принимает 32 hex-символа для AES-128 либо 64 для AES-256. Для расшифрования нужны исходный ключ, режим и, для AEAD, те же байты AAD. Без `--output` программа добавляет к имени входного файла `.enc` или `.dec`. При шифровании без `--key` выводится сгенерированный ключ AES-128. Сохраните его отдельно.

Пример AES-256-CBC. Все ключи и пароли в примерах предназначены для демонстрации.

```text
cryptocore --algorithm aes --mode cbc --encrypt --key 00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100 --input plain.bin --output cipher.bin
cryptocore --algorithm aes --mode cbc --decrypt --key 00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100 --input cipher.bin --output decoded.bin
```

Для полного цикла с другими классическими режимами замените `cbc` одинаково в обеих командах.

| Режим | Формат файла | Особенности |
| --- | --- | --- |
| `ecb` | шифртекст | PKCS#7, видны повторяющиеся блоки, подходит для учебных тестов |
| `cbc` | IV 16 байт ∥ шифртекст | PKCS#7 |
| `cfb` | IV 16 байт ∥ шифртекст | сегмент 128 бит |
| `ofb` | IV 16 байт ∥ шифртекст | требуются уникальные IV с одним ключом |
| `ctr` | начальный счётчик 16 байт ∥ шифртекст | нельзя повторять блоки счётчика с одним ключом |
| `gcm` | nonce 12 байт ∥ шифртекст ∥ тег 16 байт | проверка тега и AAD |
| `etm` | IV 16 байт ∥ шифртекст ∥ тег 32 байта | AES-CTR + HMAC-SHA-256 |

Для внешнего CBC/CFB/OFB/CTR-шифртекста без префикса укажите исходный IV через `--iv`. Для встроенных файлов оставьте IV в файле. CFB/OFB/CTR отклоняют пустой шифртекст в текущем API. Для пустого файла используйте GCM.

### GCM и AAD

AAD аутентифицируется вместе с шифртекстом. Приложение хранит AAD отдельно. Здесь `7631` — байты строки `v1`.

```text
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --aad 7631 --input plain.bin --output cipher.gcm
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --aad 7631 --input cipher.gcm --output decoded.bin
```

Без `--aad` используется пустая строка байтов. Программа по умолчанию генерирует nonce. Для тестовых векторов можно передать `--nonce` длиной 24 hex-символа, а `--iv` служит его алиасом. Повторять пару ключ–nonce нельзя.

### Encrypt-then-MAC

```text
cryptocore --algorithm aes --mode etm --encrypt --key 00112233445566778899aabbccddeeff --aad 7631 --input plain.bin --output cipher.etm
cryptocore --algorithm aes --mode etm --decrypt --key 00112233445566778899aabbccddeeff --aad 7631 --input cipher.etm --output decoded.bin
```

Переданный ключ служит мастер-ключом для двух производных ключей. IV хранится в пакете. При сбое аутентификации GCM или ETM команда завершится с кодом 1 до записи результата.

## Хеши, HMAC и вывод ключей

```text
cryptocore dgst --algorithm sha256 --input plain.bin --output plain.sha256
cryptocore dgst --algorithm sha3-256 --input plain.bin
cryptocore dgst --algorithm sha256 --hmac --key 001122 --input plain.bin --output plain.hmac
cryptocore dgst --algorithm sha256 --hmac --key 001122 --input plain.bin --verify plain.hmac
cryptocore derive --algorithm pbkdf2 --password-file password.txt --iterations 100000 --length 32 --output key.bin
```

Чтобы проверить обычный хеш, сравните его первое поле с ожидаемым дайджестом из доверенного источника. `--verify` относится к HMAC. Для HMAC сверяющая сторона должна владеть тем же секретным ключом.

`derive` печатает ключ и соль в hex, а с `--output` дополнительно сохраняет двоичный ключ в новый файл. Файл пароля читается побайтно, включая конечный перевод строки. Альтернатива — `--password 'демонстрация'`. Сохраните соль, длину и число итераций для воспроизведения. Значение `--length 16` даёт ключ для AES-128, а `--length 32` для AES-256. В `--key` передаётся напечатанный hex-ключ.

## Типовые ошибки

| Симптом | Что проверить |
| --- | --- |
| Ошибка аргументов (код 2) | Укажите режим, вход и ровно один из `--encrypt` или `--decrypt`. Посмотрите `--help`. |
| Неверный ключ, nonce или IV | Ключ содержит 32 или 64 hex-символа. IV содержит 32, nonce GCM — 24. |
| `Authentication failed` (код 1) | Сверьте ключ, AAD и целостность входного файла. Проверьте, что используете правильный режим. |
| HMAC не совпадает | Проверьте исходные байты, ключ и первое поле файла тега. |
| Файл невозможно прочитать или записать | Проверьте путь, права и наличие каталога. Для `derive --output` нужен свободный путь. |
| `openssl enc` отклоняет GCM | Тест проекта сравнивает GCM через OpenSSL EVP. |

## Безопасность и краткая справка

Для учебного шифрования с контролем целостности используйте GCM со случайным nonce. ECB, CBC, CFB, OFB и CTR сами по себе не аутентифицируют данные. Сохраняйте ключ отдельно от результата, используйте уникальные ключи по назначению, сильные пароли и свежую 16-байтную соль. Аргументы команд и stdout могут попадать в историю и журналы. Реализация учебная. Для рабочих секретов используйте проверенную библиотеку и утверждённые форматы.

| Задача | Команда |
| --- | --- |
| Справка | `cryptocore --help`, `cryptocore dgst --help`, `cryptocore derive --help` |
| Шифрование и расшифрование | `cryptocore --algorithm aes --mode ... --encrypt/--decrypt --input ...` |
| Хеш или HMAC | `cryptocore dgst --algorithm ... --input ...` |
| Ключ из пароля | `cryptocore derive --password-file ...` |

OpenSSL предоставляет те же базовые криптографические примитивы. Внешнему инструменту нужно отдельно передать префиксы и тег из формата CryptoCore. GPG использует формат OpenPGP, рассчитанный на самостоятельный обмен зашифрованными сообщениями.

# futag-rs

Проект [FUTAG](https://github.com/ispras/Futag), перенесённый на язык Rust. Оригинальный FUTAG разработан в ИСП РАН. Проект использует analysis JSON FUTAG и формирует цели LibFuzzer или AFL++ для C и C++ библиотек без Python.

Это производной перенос, а не официальный upstream. История переноса выделена из рабочего форка [morgonf/Futag](https://github.com/morgonf/Futag) в самостоятельный Rust-проект. Лицензия исходного проекта сохранена, GNU GPL v3.

## Текущие возможности

- Чтение существующего `futag-analysis-result.json`.
- Обнаружение toolchain из `futag-llvm` или системного `PATH`.
- Генерация memcpy-обёрток.
- Генерация обёрток FuzzedDataProvider и BlobStamper.
- Режимы LibFuzzer и AFL++.
- Internal contexts с выбором создателей и освобождением объектов.
- Параллельная компиляция и разделение результатов на `succeeded` и `failed`.
- Golden-тесты без Python.

Проект ещё не воспроизводит весь Python API FUTAG. `ContextGenerator`, `Builder`, `ConsumerBuilder`, `Fuzzer`, Natch, coverage и SVRES находятся в плане переноса `PORTING.md`.

## Требования

- Rust 1.85 или новее.
- Для генерации достаточно analysis JSON.
- Для компиляции нужен Clang с libFuzzer или AFL++.
- Для end-to-end тестов нужен внешний `futag-llvm` и Docker-образ `futag-build:ubuntu22` из исходного проекта.

C++ анализатор в этот репозиторий не входит. Его результаты принимаются через существующий JSON-интерфейс.

## Установка и запуск

Готовый `futag` является самостоятельным исполняемым файлом. Cargo и Python для его запуска не нужны.

### Готовый бинарник

Скачайте архив для Linux x86_64 со страницы [GitHub Releases](https://github.com/morgonf/futag-rs/releases/latest) и распакуйте его.

```bash
tar -xzf futag-v3.0.2-x86_64-unknown-linux-gnu.tar.gz
./futag-v3.0.2-x86_64-unknown-linux-gnu/futag --help
```

Архив содержит бинарник, README, LICENSE и NOTICE. SHA-256 архива опубликован рядом с ним.

### Сборка из исходников

Cargo требуется только на этапе сборки.

```bash
cargo build --release --locked
./target/release/futag --version
./target/release/futag --help
```

### Установка в PATH

```bash
cargo install --locked --path .
futag --version
futag toolchain
```

По умолчанию `cargo install` помещает бинарник в `~/.cargo/bin`. Этот каталог должен быть добавлен в `PATH`.

## Сборка и тесты

```bash
cargo build --all-targets --all-features
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
```

Два end-to-end теста помечены `ignore`, поскольку требуют внешний toolchain. В обычном наборе выполняются unit и golden-тесты.

Для намеренного обновления эталонов после проверенного изменения поведения используется отдельный режим.

```bash
FUTAG_UPDATE_GOLDEN=1 cargo test --test differential
```

После обновления нужно проверить diff эталонов и повторить `cargo test` без переменной окружения.

## Использование

Показать обнаруженные инструменты.

```bash
cargo run -- toolchain
cargo run -- toolchain --futag-llvm /path/to/futag-llvm
```

Сгенерировать memcpy-цели.

```bash
cargo run -- generate --library-root /path/to/library --backend memcpy
```

Сгенерировать FDP-цели с internal contexts.

```bash
cargo run -- generate --library-root /path/to/library --backend fdp --internal-contexts
```

Сгенерировать AFL++-цели.

```bash
cargo run -- generate --library-root /path/to/library --backend memcpy --target-type aflplusplus
```

Скомпилировать ранее созданные цели.

```bash
cargo run -- compile --library-root /path/to/library --futag-llvm /path/to/futag-llvm --workers 4 --keep-failed
```

По умолчанию ожидается такая структура библиотеки.

```text
library/
├── .futag-analysis/
│   └── futag-analysis-result.json
├── .futag-build/
│   └── compile_commands.json
└── .futag-install/
```

Пути можно переопределить параметрами CLI. Полный список доступен через `cargo run -- generate --help` и `cargo run -- compile --help`.

## End-to-end тестирование

Внешний toolchain задаётся через `FUTAG_LLVM`. Тесты компилируют и запускают настоящие C-обёртки с libFuzzer, поэтому нужна совместимая Linux-среда. Исходный проект использует для этого Docker-образ `futag-build:ubuntu22`.

```bash
cargo test --test end_to_end --no-run
FUTAG_LLVM=/path/to/futag-llvm cargo test --test end_to_end -- --ignored
```

Для воспроизведения проверки из исходного проекта используется Docker. Репозиторий монтируется только на чтение, артефакты создаются во временном каталоге контейнера.

## MIRAI

План дополнительной верификации Rust-кода находится в `MIRAI.md`. Он предусматривает проверку совместимости toolchain, корпус известных дефектов и учёт неполноты анализа. MIRAI не заменяет Clippy, тесты и Miri.

## Лицензия

GNU General Public License v3.0. Текст лицензии находится в `LICENSE`. Атрибуция исходного проекта и ИСП РАН находится в `NOTICE`.

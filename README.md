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
- Consumer contexts с порядком вызовов по CFG, фильтрами файлов и освобождением объектов.
- Сборка и анализ библиотек через CMake, Make, configure и Meson.
- Сборка потребителей и получение consumer contexts через C++ analyzer.
- Параллельная компиляция и разделение результатов на `succeeded` и `failed`.
- Запуск libFuzzer, повторный запуск crash-артефактов и разбор backtrace.
- Coverage через `llvm-profdata` и `llvm-cov`, отчёты SVRES.
- GDB-разбор crash-артефактов с типами и значениями переменных.
- NatchGenerator, big-endian seed corpus и запуск с Natch corpus.
- Golden-тесты без Python.

Основные возможности Python API FUTAG перенесены и прошли дифференциальную приёмку на json-c и libarchive. Границы проверки и дальнейшие действия описаны в `PORTING.md`.

Известные дефекты генераторов перечислены в `verification/KNOWN_ISSUES.md`. Golden-тесты проверяют совпадение с исходным генератором, а не корректность каждой создаваемой обёртки.

## Требования

- Для запуска готового бинарника Rust и Cargo не требуются.
- Для сборки нужен Rust 1.85 или новее.
- Для генерации достаточно analysis JSON.
- Для компиляции нужен Clang с libFuzzer или AFL++.
- Для end-to-end тестов нужен внешний `futag-llvm` и Docker-образ `futag-build:ubuntu22` из исходного проекта.

C++ анализатор в этот репозиторий не входит. Его результаты принимаются через существующий JSON-интерфейс.

## Установка и запуск

Готовый `futag` запускается как самостоятельный исполняемый файл. Cargo и Python для его запуска не нужны.

### Готовый бинарник

Скачайте архив и checksum с [GitHub Releases](https://github.com/morgonf/futag-rs/releases/latest). В примере используется `v3.0.2`, при выходе новой версии измените `VERSION`.

```bash
VERSION=v3.0.2
TARGET=x86_64-unknown-linux-gnu
curl -fLO "https://github.com/morgonf/futag-rs/releases/download/${VERSION}/futag-${VERSION}-${TARGET}.tar.gz"
curl -fLO "https://github.com/morgonf/futag-rs/releases/download/${VERSION}/futag-${VERSION}-${TARGET}.tar.gz.sha256"
sha256sum -c "futag-${VERSION}-${TARGET}.tar.gz.sha256"
tar -xzf "futag-${VERSION}-${TARGET}.tar.gz"
```

Для запуска без установки выполните бинарник из архива.

```bash
./futag-v3.0.2-x86_64-unknown-linux-gnu/futag --version
./futag-v3.0.2-x86_64-unknown-linux-gnu/futag --help
```

Для установки в домашний каталог скопируйте его в `~/.local/bin`.

```bash
mkdir -p "$HOME/.local/bin"
cp "futag-${VERSION}-${TARGET}/futag" "$HOME/.local/bin/futag"
export PATH="$HOME/.local/bin:$PATH"
futag --version
futag toolchain
```

`export PATH` действует в текущем shell. Для постоянной настройки добавьте `~/.local/bin` в `PATH` через файл профиля shell. Архив также содержит README, LICENSE и NOTICE.

### Сборка из исходников

Cargo требуется только на этапе сборки.

```bash
git clone https://github.com/morgonf/futag-rs.git
cd futag-rs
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

Три end-to-end теста помечены `ignore`, поскольку требуют внешний toolchain. В обычном наборе выполняются unit и golden-тесты.

Для намеренного обновления эталонов после проверенного изменения поведения используется отдельный режим.

```bash
FUTAG_UPDATE_GOLDEN=1 cargo test --test differential
```

После обновления нужно проверить diff эталонов и повторить `cargo test` без переменной окружения.

## Использование

Команды ниже предполагают, что `futag` находится в `PATH`.

Показать обнаруженные инструменты.

```bash
futag toolchain
futag toolchain --futag-llvm /path/to/futag-llvm
```

Собрать и проанализировать библиотеку с автоматическим выбором build system.

```bash
futag build --library-root /path/to/library --futag-llvm /path/to/futag-llvm
```

Объединить уже созданные analyzer-файлы без повторной сборки.

```bash
futag analyze --library-root /path/to/library
```

Собрать потребителя и получить контексты вызовов.

```bash
futag consumer-build --library-root /path/to/library --consumer-root /path/to/consumer --futag-llvm /path/to/futag-llvm
```

Объединить уже созданные consumer analyzer-файлы без повторной сборки.

```bash
futag consumer-analyze --library-root /path/to/library --consumer-root /path/to/consumer
```

Сгенерировать memcpy-цели.

```bash
futag generate --library-root /path/to/library --backend memcpy
```

Сгенерировать FDP-цели с internal contexts.

```bash
futag generate --library-root /path/to/library --backend fdp --internal-contexts
```

Сгенерировать AFL++-цели.

```bash
futag generate --library-root /path/to/library --backend memcpy --target-type aflplusplus
```

Сгенерировать цели и seed corpus из Natch JSON.

```bash
futag natch --library-root /path/to/library --natch-json /path/to/natch.json
```

Сгенерировать цель из Natch callstack JSON и при необходимости сразу скомпилировать её.

```bash
futag callstack --library-root /path/to/library --callstack /path/to/callstack.json --futag-llvm /path/to/futag-llvm --compile
```

Флаг `--build` перед генерацией запускает сборку и анализ библиотеки. Без него используется существующий analysis JSON.

Сгенерировать цели из контекстов потребителя.

```bash
futag context --library-root /path/to/library
```

По умолчанию контексты читаются из `.futag-consumer/futag-contexts.json`, а обёртки записываются в `futag-context-fuzz-drivers`. Параметры `--consumer-include` и `--consumer-exclude` фильтруют файлы потребителя по glob-шаблонам.

Скомпилировать ранее созданные цели.

```bash
futag compile --library-root /path/to/library --futag-llvm /path/to/futag-llvm --workers 4 --keep-failed
```

Запустить собранные цели с коротким лимитом и собрать coverage.

```bash
futag fuzz --fuzz-driver-path /path/to/library/futag-fuzz-drivers --futag-llvm /path/to/futag-llvm --totaltime 60 --coverage --source-path /path/to/library
```

Добавить GDB-разбор crashes или использовать Natch corpus.

```bash
futag fuzz --fuzz-driver-path /path/to/library/futag-fuzz-drivers --futag-llvm /path/to/futag-llvm --totaltime 60 --gdb
futag fuzz --fuzz-driver-path /path/to/library/futag-fuzz-drivers --futag-llvm /path/to/futag-llvm --totaltime 60 --natch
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

Пути можно переопределить параметрами CLI. Полный список доступен через `futag generate --help` и `futag compile --help`.

## End-to-end тестирование

Внешний toolchain задаётся через `FUTAG_LLVM`. Тесты компилируют и запускают настоящие C-обёртки с libFuzzer, поэтому нужна совместимая Linux-среда. Исходный проект использует для этого Docker-образ `futag-build:ubuntu22`.

```bash
cargo test --test end_to_end --no-run
FUTAG_LLVM=/path/to/futag-llvm cargo test --test end_to_end -- --ignored
```

Для воспроизведения проверки из исходного проекта используется Docker. Репозиторий монтируется только на чтение, артефакты создаются во временном каталоге контейнера.

## MIRAI

Состояние дополнительной верификации Rust-кода находится в `MIRAI.md`. Проверка toolchain, корпус и выбранных entry points новых модулей завершена. Полный анализ остановлен внутренней ошибкой Z3. MIRAI не заменяет Clippy, тесты и Miri и не входит в обязательный gate.

## Лицензия

GNU General Public License v3.0. Текст лицензии находится в `LICENSE`. Атрибуция исходного проекта и ИСП РАН находится в `NOTICE`.

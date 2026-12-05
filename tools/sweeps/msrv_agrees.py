#!/usr/bin/env python3
"""Метелка: заявленный минимум компилятора и тот, которым его проверяют, — одно число.

Правило словами: **`rust-version` из `Cargo.toml` стоит в каждой строке
работы `msrv` в `ci.yml`, где назван тулчейн.**

Заведена по настоящей поломке, и поломка была та самая, от которой
метелки вообще существуют: `rust-version = "1.85"` простоял месяцы,
не проверяемый ничем. `rust-toolchain.toml` закрепляет **канал**
(`stable`), а не версию, поэтому прогон шёл на свежем компиляторе;
`cargo +1.85 check --workspace` отказывается сразу — сорок семь
пакетов в графе требуют 1.91. На это неверное число опирались доводы
в `deny.toml` и `Cargo.toml` («переход поднимет MSRV с 1.85 до 1.89»),
то есть неправда успела стать основанием решений.

Проверка в CI завелась 5 декабря 2026 — и тут же появилось второе
место, где версия написана числом: `cargo +<версия>` не умеет читать
`rust-version`. Два списка, расходящиеся молча, это ровно та форма,
которую стерегут метелки: подними `rust-version`, забудь работу — и
минимум будет проверяться **ниже заявленного**, то есть проверка
станет слабее обещания, не покраснев.

Чего эта метелка **не** стережёт: что само число верно. Верно оно или
нет, говорит только прогон `cargo +<версия> check` — то есть работа
в CI, а не текст. Метелка сверяет согласие двух файлов, прогон —
работу; то же разделение, что у `ladder_in_ci`.

Находок в чистом дереве должно быть ноль.
"""

import pathlib
import re
import sys

ROOT_DIR = pathlib.Path(__file__).resolve().parents[2]

manifest = (ROOT_DIR / "Cargo.toml").read_text(encoding="utf-8")
found = re.search(r'^rust-version = "([0-9.]+)"', manifest, re.M)
if not found:
    print("НЕ НАЙДЕНО: `rust-version` в Cargo.toml — метелке нечего сверять")
    sys.exit(1)
declared = found.group(1)

ci = (ROOT_DIR / ".github/workflows/ci.yml").read_text(encoding="utf-8")

# Работа `msrv` целиком: от её имени до следующей работы того же отступа.
job = re.search(r"\n  msrv:\n(.*?)(?=\n  [a-z-]+:\n)", ci, re.S)
if not job:
    print("НЕ НАЙДЕНА: работа `msrv` в ci.yml — минимум не проверяется ничем")
    sys.exit(1)
body = job.group(1)

# Числа версий в командах: `rustup toolchain install X`, `cargo +X ...`.
# Комментарии не считаются: в них версия называется в разборе, и требовать
# от разбора нынешнего числа значило бы запрещать писать «стояло 1.85».
commands = [
    line for line in body.split("\n") if re.match(r"^\s*(run:|- run:|\s+[a-z])", line) is not None
]
versions = []
for line in commands:
    if line.lstrip().startswith("#"):
        continue
    versions += re.findall(r"rustup toolchain install ([0-9][0-9.]*)", line)
    versions += re.findall(r"cargo \+([0-9][0-9.]*)", line)

if not versions:
    print("НЕ НАЙДЕНО: в работе `msrv` не назван ни один тулчейн числом")
    sys.exit(1)

bad = False
for version in versions:
    if version != declared:
        print(f"ci.yml зовёт {version}, а Cargo.toml обещает {declared}")
        bad = True

print(f"мест с версией осмотрено: {len(versions)}, заявлено {declared}")
sys.exit(1 if bad else 0)

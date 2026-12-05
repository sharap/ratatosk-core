#!/usr/bin/env python3
"""Метелка: нумерованный список в документах идет по порядку.

Правило словами: **внутри одного раздела номер пункта либо на единицу
больше предыдущего, либо равен единице** (это новый список). Всё
остальное — пропуск или повтор номера.

Заведена по настоящей поломке, и поломка эта случалась дважды. Список
правок спеки в `phase2-plan.md` шел 1…19, после чего начинался заново
с 12 — пункты «12»–«17» существовали **в двух экземплярах**. В первый
раз двойной номер приехал правкой, вставившей пункт в середину; во
второй — разделителем `---`, из-за которого второй блок выглядел новым
списком. Планируют по таким спискам именно номерами («пункт 14
закрыт»), и сказать, какой из двух четырнадцатых закрыт, нельзя.

**Почему это не ловит ничто другое.** `cargo` на разметку не смотрит
вовсе, `rustfmt` — тоже; разъехавшуюся нумерацию не видит ни одна
ступень лестницы. Браузер её прячет: многие отрисовщики нумеруют
пункты сами, и человек видит аккуратные 1…25 там, где в файле
написано иначе.

Чего эта метелка **не** стережет: что сами пункты не повторяют друг
друга по смыслу, что список полон, что порядок в нем осмысленный,
и что номер, на который ссылаются из другого документа, ведет туда
же. Только то, что номера идут по порядку.

Находок в чистом дереве должно быть ноль.
"""

import pathlib
import re
import sys

ROOT_DIR = pathlib.Path(__file__).resolve().parents[2]

# Документы, по которым планируют. Спецификации сюда не входят
# сознательно: они не наши — нумерация в них своя и менять её нельзя.
DOCS = [
    "phase2-plan.md",
    "TESTING.md",
    "HANDOFF.md",
    "ARCHITECTURE.md",
    "README.md",
    "CONTRIBUTING.md",
    "CLAUDE.md",
    "ANDROID.md",
    "DESKTOP.md",
    "FFI.md",
    "SECURITY.md",
    "tools/sweeps/README.md",
]

ITEM = re.compile(r"^(\s*)(\d+)\. ")
HEADING = re.compile(r"^#{1,6} ")
FENCE = re.compile(r"^\s*(```|~~~)")

bad = False
seen = 0

for name in DOCS:
    path = ROOT_DIR / name
    if not path.exists():
        print(f"НЕТ ФАЙЛА: {name} — поправь список в метелке")
        bad = True
        continue

    # Последний номер на каждом уровне отступа внутри текущего раздела.
    last: dict[int, int] = {}
    in_fence = False

    for number_of, line in enumerate(path.read_text(encoding="utf-8").split("\n"), 1):
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if HEADING.match(line):
            last = {}
            continue

        found = ITEM.match(line)
        if not found:
            continue

        indent = len(found.group(1))
        number = int(found.group(2))
        seen += 1

        before = last.get(indent)
        if number != 1 and before is not None and number != before + 1:
            print(f"{name}:{number_of}: после пункта {before} идет {number}")
            bad = True

        last[indent] = number
        # Вложенные списки глубже этого уровня начинаются заново.
        for deeper in [key for key in last if key > indent]:
            del last[deeper]

print(f"пунктов осмотрено: {seen} в {len(DOCS)} документах")
sys.exit(1 if bad else 0)

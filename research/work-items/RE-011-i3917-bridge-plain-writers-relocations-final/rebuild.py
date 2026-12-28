#!/usr/bin/env python3
"""Fill and audit the relocation fields of bridge functions that the registry has under another owner or as library code (#3917).

Usage: rebuild.py --select | --write | --check | --self-test | --apply. The code is in RE-001-node115-relocation-engine/engine.py.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
                       / "research/work-items/RE-001-node115-relocation-engine"))
import engine  # noqa: E402

MARK = "listed in rows.txt"


def select():
    """The engine selects by owner. It is shown the rows of rows.txt under a mark instead; no owner is written anywhere."""
    wanted = {int(line.split()[0], 16) for line in (HERE / "rows.txt").read_text(encoding="utf-8").splitlines()}
    registry, seen = engine.shards, set()

    def marked():
        for path, doc in registry():
            rows = []
            for w in doc.get("windows", []):
                if w["target"] == "node115" and w["start"] in wanted:
                    seen.add(w["start"])
                    w = {**{k: v for k, v in w.items() if k != "dependency"}, "component": MARK}
                rows.append(w)
            yield path, {**doc, "windows": rows}
    engine.shards = marked
    try:
        engine.select(HERE, MARK, 3917, 0, 1 << 63, None, None)
    finally:
        engine.shards = registry
    engine.need(seen == wanted, "no window: %s" % [hex(a) for a in sorted(wanted - seen)])
    chosen = {w["start"] for w in json.loads((HERE / "previous.json").read_text(encoding="utf-8"))["windows"]}
    engine.need(chosen == wanted, "not selected: %s" % [hex(a) for a in sorted(wanted - chosen)])


if __name__ == "__main__":
    if sys.argv[1:] == ["--select"]:
        select()
    else:
        engine.main(packet=HERE)

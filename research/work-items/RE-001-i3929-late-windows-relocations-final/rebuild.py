#!/usr/bin/env python3
"""Fill and audit the relocation fields of 24 windows that landed after the placement packet of their component (#3929).

Usage: rebuild.py --select | --write | --check | --self-test | --apply
The placement code is RE-001-node115-relocation-engine/engine.py. The rows of windows.json are taken whatever owner or
dependency tag they have.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-relocation-engine"))
import engine  # noqa: E402


def select():
    starts, shards = {int(a, 16) for a in json.loads((HERE / "windows.json").read_text(encoding="utf-8"))}, engine.shards

    def chosen():
        for path, doc in shards():
            for w in doc.get("windows", []):
                if w["target"] == "node115":
                    w["component"] = "listed" if w["start"] in starts else "other"
                    if w["start"] in starts:
                        w.pop("dependency", None)
            yield path, doc
    engine.shards = chosen
    engine.select(HERE, "listed", 3929, 0, 1 << 63, None, None)


if __name__ == "__main__":
    if sys.argv[1:] == ["--select"]:
        sys.exit(select())
    engine.main(packet=HERE)

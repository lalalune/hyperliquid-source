#!/usr/bin/env python3
"""Fill and audit the relocation fields of the fees windows whose sources have the first-party Locations of #115 (#3913).

Usage: rebuild.py --select | --check | --self-test | --write | --apply
The placement code is in RE-001-node115-relocation-engine/engine.py. The windows are the ones of RE-004-i3913-fees-right-locations.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-relocation-engine"))
import engine  # noqa: E402


def select():
    """The engine's selection over the rows of windows.json, whatever owner or tag they have. The rows keep both."""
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
    engine.select(HERE, "listed", 3913, 0, 1 << 63, None, None)


if __name__ == "__main__":
    if sys.argv[1:] == ["--select"]:
        sys.exit(select())
    engine.main(packet=HERE)

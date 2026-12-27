#!/usr/bin/env python3
"""Fill and audit the relocation fields of the registered rust-alloc windows of node #115 from 0x391e790 to 0x10000000 (#11390).

Usage: rebuild.py --select | --write | --check | --self-test | --apply
The placement code is RE-001-node115-relocation-engine/engine.py. Every node115 row with the dependency tag rust-alloc that starts in that range is taken,
whatever component owns it; rows that already equal #115 in full are passed over by the engine.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-relocation-engine"))
import engine  # noqa: E402

DEPENDENCY = "rust-alloc"
LOW, HIGH = 0x391e790, 0x10000000


def select():
    shards = engine.shards

    def chosen():
        for path, doc in shards():
            for w in doc.get("windows", []):
                if w["target"] == "node115":
                    listed = w.get("dependency") == DEPENDENCY and LOW <= w["start"] < HIGH
                    w["component"] = "listed" if listed else "other"
                    if listed:
                        w.pop("dependency", None)
            yield path, doc
    engine.shards = chosen
    engine.select(HERE, "listed", 11390, 0, 1 << 63, None, None)


if __name__ == "__main__":
    if sys.argv[1:] == ["--select"]:
        sys.exit(select())
    engine.main(packet=HERE)

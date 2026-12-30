"""Register one census delta without regrouping any existing shard rows."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register

SHARD = "research/byte-windows/dep-rust-alloc-02.json"


def main():
    index = ROOT / "research/byte-windows.json"
    before = json.loads(index.read_text(encoding="utf-8"))
    if SHARD not in before["shards"]:
        raise ValueError("missing allocator shard")
    register(HERE)
    after = json.loads(index.read_text(encoding="utf-8"))
    row = after["windows"].pop()
    if (row["component"], row["dependency"], row["evidence"]) != (
        "l1-shared", "rust-alloc", (HERE / "census.json").relative_to(ROOT).as_posix()
    ) or after["windows"] != before["windows"]:
        raise ValueError("unexpected census delta")
    # The allocator shard also contains rows reclassified as vendored-crates.
    # Repartitioning it would rewrite unrelated registrations.
    path = ROOT / SHARD
    shard = json.loads(path.read_text(encoding="utf-8"))
    shard["windows"].append(row)
    path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    index.write_text(json.dumps(after, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

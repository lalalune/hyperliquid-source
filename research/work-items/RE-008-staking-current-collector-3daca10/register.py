"""Use register_census_delta and file just this collector in fp-staking."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register


def main():
    registry = ROOT / "research/byte-windows.json"
    dest = "research/byte-windows/fp-staking.json"
    register(HERE)
    index = json.loads(registry.read_bytes())
    row, = [w for w in index["windows"] if w["id"] == "node115-staking-current-collector-3daca10"]
    if dest not in index["shards"] or row["component"] != "staking" or row["start"] != 0x3daca10:
        raise ValueError("staking shard")
    index["windows"].remove(row)
    shard = json.loads((ROOT / dest).read_bytes())
    shard["windows"].append(row)
    (ROOT / dest).write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    registry.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

"""Register only the hvs step in the existing rust-alloc shard alongside next_leaf_edge."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX, STEP, EDGE

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register


if __name__ == "__main__":
    register(HERE)
    index = ROOT / "research/byte-windows.json"
    registry = json.loads(index.read_bytes())
    row, = [r for r in registry["windows"] if r["id"].startswith(WINDOW_PREFIX)]
    assert row["start"] == STEP and row["dependency"] == "rust-alloc"
    shard = ROOT / "research/byte-windows/dep-rust-alloc-01.json"
    assert shard.relative_to(ROOT).as_posix() in registry["shards"]
    data = json.loads(shard.read_bytes())
    assert any(r["start"] == EDGE and r.get("dependency") == "rust-alloc" for r in data["windows"])
    data["windows"].append(row)
    registry["windows"].remove(row)
    for path, doc in [(shard, data), (index, registry)]:
        path.write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")

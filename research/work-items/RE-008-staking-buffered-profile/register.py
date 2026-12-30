"""Use the census registrar and the shard containing the staking EpochTracker."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register

if __name__ == "__main__":
    register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    assert [w["start"] for w in rows] == [0x2012290, 0x20ac350]
    shard = ROOT / "research/byte-windows/dep-vendored-crates-06.json"
    assert shard.relative_to(ROOT).as_posix() in doc["shards"]
    dep = json.loads(shard.read_bytes())
    assert any(w["start"] == 0x1f0c9c0 and w["dependency"] == "vendored-crates" for w in dep["windows"])
    dep["windows"].extend(rows)
    doc["windows"] = [w for w in doc["windows"] if w not in rows]
    for path, registry in ((shard, dep), (index, doc)):
        path.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")

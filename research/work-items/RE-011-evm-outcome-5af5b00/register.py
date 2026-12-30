"""Route the wire record to evm and dependencies to the shared crate shard."""
import json
import sys

from census import HERE, ROOT, WINDOW_PREFIX, TX, SEQ

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register

if __name__ == "__main__":
    register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    assert len(rows) == 2 and all(w["component"] == "evm" for w in rows)
    assert [w["start"] for w in rows if "dependency" not in w] == [TX]
    assert [w["start"] for w in rows if "dependency" in w] == [SEQ]
    compact = dict(separators=(",", ":"))
    for name, dep in [("fp-evm", False), ("dep-vendored-crates-06", True)]:
        path = f"research/byte-windows/{name}.json"
        assert path in doc["shards"]
        shard = ROOT / path
        obj = json.loads(shard.read_bytes())
        obj["windows"].extend(w for w in rows if ("dependency" in w) == dep)
        shard.write_text(json.dumps(obj, **(compact if dep else dict(indent=2))) + "\n", encoding="utf-8")
    doc["windows"] = [w for w in doc["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
    index.write_text(json.dumps(doc, ensure_ascii=False, **compact) + "\n", encoding="utf-8")

"""Route the new serde specialization to the shared dependency shard."""
import json
import sys

from census import HERE, ROOT, WINDOW_PREFIX, SEQ

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register

if __name__ == "__main__":
    register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    row, = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    assert row["component"] == "evm" and row["start"] == SEQ
    assert row["dependency"] == "vendored-crates"
    path = "research/byte-windows/dep-vendored-crates-06.json"
    assert path in doc["shards"]
    shard = ROOT / path
    obj = json.loads(shard.read_bytes())
    obj["windows"].append(row)
    shard.write_text(json.dumps(obj, separators=(",", ":")) + "\n", encoding="utf-8")
    doc["windows"].remove(row)
    index.write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")

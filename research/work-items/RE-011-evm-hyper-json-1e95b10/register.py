"""Register the four HyperEvm and EvmState JSON readers in the EVM shard."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX, CASES

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register

if __name__ == "__main__":
    register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    assert sorted(w["start"] for w in rows) == sorted(CASES)
    assert all(w["component"] == "evm" and "dependency" not in w for w in rows)
    path = "research/byte-windows/fp-evm.json"
    assert path in doc["shards"]
    shard = ROOT / path
    text = shard.read_text(encoding="utf-8")
    obj = json.loads(text)
    style = dict(indent=2) if text.startswith("{\n") else dict(separators=(",", ":"))
    obj["windows"].extend(rows)
    shard.write_text(json.dumps(obj, **style) + "\n", encoding="utf-8")
    doc["windows"] = [w for w in doc["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
    index.write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")

"""Register the two first-party EVM rows through register_census_delta."""
import json
import sys

from census import HERE, ROOT, WINDOW_PREFIX, TX, PRETTY

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register

if __name__ == "__main__":
    register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    assert [w["start"] for w in rows] == [TX, PRETTY]
    assert all(w["component"] == "evm" and "dependency" not in w for w in rows)
    shard = ROOT / "research/byte-windows/fp-evm.json"
    obj = json.loads(shard.read_bytes())
    obj["windows"].extend(rows)
    shard.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    doc["windows"] = [w for w in doc["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
    index.write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")

"""Route the wire record to evm and dependencies to the shared crate shard."""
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
    if not (len(rows) == 8 and all(w["component"] == "evm" for w in rows)):
        raise AssertionError()
    if not ([w["start"] for w in rows if "dependency" not in w] == [TX, PRETTY]):
        raise AssertionError()
    compact = dict(separators=(",", ":"))
    for name, dep in [("fp-evm", False), ("dep-vendored-crates-06", True)]:
        path = f"research/byte-windows/{name}.json"
        if not (path in doc["shards"]):
            raise AssertionError()
        shard = ROOT / path
        obj = json.loads(shard.read_bytes())
        obj["windows"].extend(w for w in rows if ("dependency" in w) == dep)
        shard.write_text(json.dumps(obj, **(compact if dep else dict(indent=2))) + "\n")
    doc["windows"] = [w for w in doc["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
    index.write_text(json.dumps(doc, ensure_ascii=False, **compact) + "\n")

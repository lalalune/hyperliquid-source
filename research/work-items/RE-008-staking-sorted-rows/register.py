"""Use the repository registrar, moving only the new rows to the shared map shard."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register

if __name__ == "__main__":
    register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    shard = ROOT / "research/byte-windows/fp-foundation.json"
    assert shard.relative_to(ROOT).as_posix() in doc["shards"]
    rows = json.loads(shard.read_bytes())
    delta = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    assert len(delta) == 2 and all(w["component"] == "foundation" for w in delta)
    rows["windows"].extend(delta)
    doc["windows"] = [w for w in doc["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
    for path, data in ((index, doc), (shard, rows)):
        path.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")

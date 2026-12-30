"""Use the shared census registrar, then file its one entry in rust-core drop glue."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX

sys.path.insert(0, str(ROOT/"tools"))
from register_census_delta import register

if __name__ == "__main__":
    register(HERE)
    index = ROOT/"research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    row, = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    assert row["start"] == 0x2dee470 and row["dependency"] == "rust-core"
    shard = ROOT/"research/byte-windows/dep-rust-core-drop-glue.json"
    assert shard.relative_to(ROOT).as_posix() in doc["shards"]
    dep = json.loads(shard.read_bytes())
    assert dep["windows"] and all(w["dependency"] == "rust-core" for w in dep["windows"])
    dep["windows"].append(row)
    doc["windows"].remove(row)
    for path, registry in ((shard, dep), (index, doc)):
        path.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False)+"\n", encoding="utf-8")

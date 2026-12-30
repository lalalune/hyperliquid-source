"""Register the six clone windows with overlap refusal, then move them to their owning shards."""
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
from register_census_delta import register

packet = Path(__file__).resolve().parent
register(packet)
index = Path("research/byte-windows.json")
doc = json.loads(index.read_text(encoding="utf-8"))
evidence = str(packet.relative_to(Path.cwd()) / "census.json")
for dependency, name, count in [("rust-core", "core-l1map-ring-folds", 5), ("rust-alloc", "alloc-02", 1)]:
    target = Path(f"research/byte-windows/dep-rust-{name}.json")
    rows = [w for w in doc["windows"] if w["evidence"] == evidence and w["dependency"] == dependency]
    if len(rows) != count or str(target) not in doc["shards"] or any(w["component"] != "foundation" for w in rows):
        raise ValueError("unexpected clone ownership")
    shard = json.loads(target.read_text(encoding="utf-8"))
    for row in rows:
        shard["windows"].append(row)
        doc["windows"].remove(row)
    target.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
index.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")

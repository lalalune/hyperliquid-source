"""Use the repository overlap checker and keep this rust-alloc delta in its existing shard."""
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
from register_census_delta import register

packet = Path(__file__).resolve().parent
register(packet)
index = Path("research/byte-windows.json")
target = Path("research/byte-windows/dep-rust-alloc-02.json")
doc = json.loads(index.read_text(encoding="utf-8"))
rows = [w for w in doc["windows"] if w["evidence"] == str(packet.relative_to(Path.cwd()) / "census.json")]
if len(rows) != 4 or str(target) not in doc["shards"]:
    raise ValueError("expected four new rust-alloc windows")
shard = json.loads(target.read_text(encoding="utf-8"))
for row in rows:
    if row["component"] != "foundation" or row["dependency"] != "rust-alloc":
        raise ValueError("ownership")
    shard["windows"].append(row)
    doc["windows"].remove(row)
target.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
index.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")

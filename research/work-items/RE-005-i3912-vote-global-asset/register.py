"""Apply register_census_delta, limiting shard regeneration to fp-action-wire."""
import json
from pathlib import Path
import sys

packet = Path(__file__).resolve().parent
root = packet.parents[2]
sys.path.insert(0, str(root / "tools"))
from register_census_delta import register
from census import WINDOW_PREFIX

index = root / "research/byte-windows.json"
shard = "research/byte-windows/fp-action-wire.json"
assert shard in json.loads(index.read_text(encoding="utf-8"))["shards"]
register(packet)
doc = json.loads(index.read_text(encoding="utf-8"))
new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
assert len(new) == 1 and all(w["component"] == "action-wire" for w in new)
doc["windows"] = [w for w in doc["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
assert all(w["dependency"] == "vendored-crates" for w in new)
rows = json.loads((root / shard).read_text(encoding="utf-8"))
rows["windows"].extend(new)
(root / shard).write_text(json.dumps(rows, separators=(",", ":")) + "\n", encoding="utf-8")
index.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")

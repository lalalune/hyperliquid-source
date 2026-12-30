"""Register this packet with the repository overlap checks, scoped to fp-foundation."""
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, "tools")
from register_census_delta import register
from shard_byte_windows import shard_registry

register(Path(__file__).resolve().parent)
index = Path("research/byte-windows.json")
target = Path("research/byte-windows/fp-foundation.json")
doc = json.loads(index.read_text(encoding="utf-8"))
rows = [w for w in doc["windows"] if w["id"].startswith("node115-fp-map-row-variants-")]
if len(rows) != 3:
    raise ValueError("expected three constructors")
# Shard only the delta. Re-sharding the full tree would move unrelated windows.
with tempfile.TemporaryDirectory(dir="work") as temp:
    root = Path(temp)
    (root/index.parent).mkdir()
    (root/index).write_text(json.dumps(dict(schema_version=1, windows=rows)), encoding="utf-8")
    if shard_registry(root)["shards"] != [str(target)] or str(target) not in doc["shards"]:
        raise ValueError("foundation shard")
    shard = json.loads(target.read_text(encoding="utf-8"))
    shard["windows"].extend(json.loads((root/target).read_text(encoding="utf-8"))["windows"])
    target.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
for row in rows:
    doc["windows"].remove(row)
index.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")

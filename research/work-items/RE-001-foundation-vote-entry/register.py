"""Use the census overlap check and restrict the shard writer to fp-foundation."""
import json
from pathlib import Path
import sys
import tempfile

from census import PACKET, ROOT, WINDOW_PREFIX

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register
from shard_byte_windows import shard_registry

index = Path("research/byte-windows.json")
shard = Path("research/byte-windows/fp-foundation.json")
register(ROOT / PACKET)
registry = json.loads(index.read_text(encoding="utf-8"))
assert str(shard) in registry["shards"]
rows = [w for w in registry["windows"] if w["id"].startswith(WINDOW_PREFIX)]
assert len(rows) == 1
with tempfile.TemporaryDirectory(dir="work") as scratch:
    scratch = Path(scratch)
    (scratch / shard.parent).mkdir(parents=True)
    subset = dict(schema_version=1, windows=rows)
    (scratch / index).write_text(json.dumps(subset), encoding="utf-8")
    assert shard_registry(scratch)["shards"] == [str(shard)]
    # Preserve dependency-tagged rows that predate the current grouping rules.
    current = json.loads(shard.read_text(encoding="utf-8"))
    current["windows"].extend(json.loads((scratch / shard).read_text(encoding="utf-8"))["windows"])
    shard.write_text(json.dumps(current, separators=(",", ":")) + "\n", encoding="utf-8")
registry["windows"] = [w for w in registry["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
index.write_text(json.dumps(registry, separators=(",", ":")) + "\n", encoding="utf-8")

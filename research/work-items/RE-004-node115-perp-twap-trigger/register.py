"""Register only this packet, keeping existing inline entries and other shards in place."""
import json
import sys
import tempfile
from pathlib import Path

from census import HERE, ROOT, WINDOW_PREFIX
from register_census_delta import register
from shard_byte_windows import shard_registry

index = ROOT / "research/byte-windows.json"
shard = Path("research/byte-windows/fp-assets.json")
pretty = index.read_bytes().startswith(b"{\n")
register(HERE)  # checks overlap across the full registry and pins evidence
doc = json.loads(index.read_bytes())
windows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
for window in windows:
    doc["windows"].remove(window)
if str(shard) not in doc["shards"]:
    sys.exit("assets shard missing")
# The global sharder would redistribute unrelated inline records as well.
with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
    stage = Path(tmp)
    (stage / shard.parent).mkdir(parents=True)
    # Only shard the delta. Existing rows include a risk attribution in fp-assets.
    (stage / "research/byte-windows.json").write_text(json.dumps(
        {"schema_version": 1, "shards": [], "windows": windows}), encoding="utf-8")
    if shard_registry(stage)["shards"] != [str(shard)]:
        sys.exit("unexpected shard split")
    original = json.loads((ROOT / shard).read_bytes())
    original["windows"].extend(json.loads((stage / shard).read_bytes())["windows"])
    (ROOT / shard).write_text(json.dumps(original, separators=(",", ":")) + "\n", encoding="utf-8")
index.write_text((json.dumps(doc, indent=2) if pretty else json.dumps(doc, separators=(",", ":"))) + "\n", encoding="utf-8")

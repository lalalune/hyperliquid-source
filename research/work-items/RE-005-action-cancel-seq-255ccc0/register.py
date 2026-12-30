"""Apply register_census_delta, limiting shard regeneration to dep-vendored-crates-06."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

packet = Path(__file__).resolve().parent
root = packet.parents[2]
sys.path.insert(0, str(root / "tools"))
from register_census_delta import register
from shard_byte_windows import shard_registry
from census import WINDOW_PREFIX

index = root / "research/byte-windows.json"
shard = "research/byte-windows/dep-vendored-crates-06.json"
assert shard in json.loads(index.read_text(encoding="utf-8"))["shards"]
register(packet)
doc = json.loads(index.read_text(encoding="utf-8"))
new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
assert len(new) == 2 and all(w["component"] == "action-wire" and w["dependency"] == "vendored-crates" for w in new)
doc["windows"] = [w for w in doc["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
with TemporaryDirectory(dir=root / "work") as tmp:
    # The general sharder removes other files in its destination. Give it only
    # the component rows and an isolated destination, retaining global pins.
    stage = Path(tmp)
    rows = json.loads((root / shard).read_text(encoding="utf-8"))
    (stage / "research").mkdir()
    # The sharder groups a single small dependency delta in dep-other.
    # Place these validated rows with the existing vendored-crates chunk.
    (stage / "research/byte-windows.json").write_text(json.dumps(dict(schema_version=1, windows=new)), encoding="utf-8")
    single = "research/byte-windows/dep-other.json"
    assert shard_registry(stage)["shards"] == [single]
    rows["windows"].extend(json.loads((stage / single).read_text(encoding="utf-8"))["windows"])
    (root / shard).write_text(json.dumps(rows, separators=(",", ":")) + "\n", encoding="utf-8")
index.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")

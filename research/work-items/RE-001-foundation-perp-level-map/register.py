"""Run the standard overlap check, then move only this delta to the foundation shard."""
import json
import sys

from pathlib import Path


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
CASES = [0x27a9d00]
WINDOW_PREFIX = "node115-foundation-perp-level-map-"

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register

index = ROOT / "research/byte-windows.json"
shard = ROOT / "research/byte-windows/fp-foundation.json"
pretty = index.read_bytes().startswith(b"{\n")
register(ROOT / PACKET)
registry = json.loads(index.read_bytes())
assert str(shard.relative_to(ROOT)) in registry["shards"]
rows = [r for r in registry["windows"] if r["id"].startswith(WINDOW_PREFIX)]
assert [r["start"] for r in rows] == list(CASES)
assert _strict_all(r["component"] == "foundation" for r in rows)
doc = json.loads(shard.read_bytes())
doc["windows"].extend(rows)
registry["windows"] = [r for r in registry["windows"] if not r["id"].startswith(WINDOW_PREFIX)]
for path, contents in [(shard, doc), (index, registry)]:
    style = {"indent": 2} if path == index and pretty else {"separators": (",", ":")}
    path.write_text(json.dumps(contents, **style) + "\n")

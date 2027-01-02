"""Register the census once, then route its rows to their dependency shards."""
import json
import sys

from census import BULK, CASES, EXISTING, PACKET, ROOT, WINDOW_PREFIX


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register

index = ROOT / "research/byte-windows.json"
pretty = index.read_bytes().startswith(b"{\n")
register(ROOT / PACKET)
registry = json.loads(index.read_bytes())
rows = [r for r in registry["windows"] if r["id"].startswith(WINDOW_PREFIX)]
assert [r["start"] for r in rows] == [a for a in CASES if a not in EXISTING]
for dep in ("rust-alloc", "rust-core"):
    path = f"research/byte-windows/dep-{dep}-02.json"
    assert path in registry["shards"]
    shard = ROOT / path
    doc = json.loads(shard.read_bytes())
    additions = [r for r in rows if (r["start"] == BULK) == (dep == "rust-alloc")]
    assert _strict_all(r["component"] == "foundation" and r["dependency"] == dep for r in additions)
    doc["windows"].extend(additions)
    shard.write_text(json.dumps(doc, separators=(",", ":")) + "\n")
registry["windows"] = [r for r in registry["windows"] if not r["id"].startswith(WINDOW_PREFIX)]
style = {"indent": 2} if pretty else {"separators": (",", ":")}
index.write_text(json.dumps(registry, **style) + "\n")

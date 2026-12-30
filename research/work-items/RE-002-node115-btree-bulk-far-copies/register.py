"""Run the standard overlap check, then move only this rust-alloc delta to the dependency shard."""
import json
import sys

from census import CASES, PACKET, ROOT, WINDOW_PREFIX

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register

index = ROOT / "research/byte-windows.json"
shard = ROOT / "research/byte-windows/dep-rust-alloc-02.json"
pretty = index.read_bytes().startswith(b"{\n")
register(ROOT / PACKET)
registry = json.loads(index.read_bytes())
assert str(shard.relative_to(ROOT)) in registry["shards"]
rows = [r for r in registry["windows"] if r["id"].startswith(WINDOW_PREFIX)]
assert [r["start"] for r in rows] == list(CASES)
assert all(r["component"] == "foundation" and r["dependency"] == "rust-alloc" for r in rows)
doc = json.loads(shard.read_bytes())
doc["windows"] = [r for r in doc["windows"] if not r["id"].startswith(WINDOW_PREFIX)] + rows
registry["windows"] = [r for r in registry["windows"] if not r["id"].startswith(WINDOW_PREFIX)]
for path, contents in [(shard, doc), (index, registry)]:
    style = {"indent": 2} if path == index and pretty else {"separators": (",", ":")}
    path.write_text(json.dumps(contents, ensure_ascii=False, **style) + "\n", encoding="utf-8")

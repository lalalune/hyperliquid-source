"""Keep existing copy registrations and register only the uncovered visitors."""
import json
import runpy
import census

shard = "research/byte-windows/exact-copies-differing-callees.json"
records = json.loads((census.HERE / "census.json").read_bytes())["records"]
rows = json.loads((census.ROOT / shard).read_bytes())["windows"]
for va in census.COVERED:
    previous, = [w for w in rows if w["start"] == va]
    current, = [r for r in records if r["start"] == va]
    census.require(previous["id"] == f"node115-dcopy-{va:x}", "copy identity")
    census.require(all(previous[k] == current[k] for k in ("end", "target_body_sha256")), "copy extent")

runpy.run_path(str(census.HERE.parent / "RE-001-node115-leaf-receivers/register.py"))

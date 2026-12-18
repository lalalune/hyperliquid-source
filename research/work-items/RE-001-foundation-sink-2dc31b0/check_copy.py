"""Compare this independently compiled instance to the single registered copy."""
import hashlib
import json
from pathlib import Path

here = Path(__file__).resolve().parent
row, = json.loads((here / "census.json").read_bytes())["records"]
copies = Path("research/work-items/RE-001-node115-exact-copy-registration")
report = json.loads((copies / "differing.json").read_bytes())
copy, = [c for c in report["records"] if c["start"] == row["start"]]
assert copy["origin_start"] == 0x2dc2a60
for key in ("end", "source_body_sha256", "target_body_sha256", "relocations"):
    assert row[key] == copy[key], key
assert hashlib.sha256((here / "bodies.bin").read_bytes()).hexdigest() == row["source_body_sha256"]
assert row["raw_equal"] == copy["raw_equal_bytes"]
assert [(r["offset"], addr) for r, addr in zip(row["relocations"], row["destinations"], strict=True)] == [
    (off, target) for off, _, _, target in copy["referents"]
]
changed = [(off, old, new) for off, _, old, new in copy["referents"] if old != new]
assert len(changed) == 9
for off, old, new in changed:
    print(f"{row['start']:#x}+{off:#x} {old:#x} -> {new:#x}")

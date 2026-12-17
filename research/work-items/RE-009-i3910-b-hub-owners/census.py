"""Run at the README baseline with make fde-index output, or refresh on a new registry."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "RE-009-i3910-storage-residual-fdes"))
import residual

if residual.sha((residual.ROOT / residual.TARGET).read_bytes()) != residual.TARGET_SHA256:
    raise SystemExit("wrong target")
windows = [w for w in residual.load_registry(residual.ROOT)["windows"]
           if w["target"] == "node115" and w["start"] >= 0x4000000]
aligned = {(w["start"], w["end"]) for w in windows if w.get("comparison_mode") != "extent-mismatch"}
storage = [w for w in windows if w["component"] == "storage"]
rows = [(s, e) for s, e, _ in residual.storage_disjoint() if s >= 0x4000000]
missing = sorted(set(rows) - aligned)
print(residual.TARGET_SHA256)
print("upper registrations", len(storage), "extent mismatches",
      [hex(w["start"]) for w in storage if w.get("comparison_mode") == "extent-mismatch"])
for name, ranges in (("upper disjoint candidates", rows), ("without exact interval", missing)):
    print(name, len(ranges), sum(e - s for s, e in ranges))
for s, e in missing:
    print(f"{s:#x}..{e:#x} {e-s}")

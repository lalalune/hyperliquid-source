"""Recount the upper RE-007 vaults scope and its direct upper-half call edges."""
from pathlib import Path
import json
import runpy
import sys
import capstone

root = Path(__file__).resolve().parents[3]
items = root / "research/work-items"
sys.path.insert(0, str(root / "tools"))
from byte_progress import load_registry

v = runpy.run_path(str(items / "RE-001-i3925-vaults-vault-rmp-serialize/verify.py"))
data = v["load_target"]()
scope = json.loads((items / "RE-007-node115-vaults-closure/records.json").read_text())
if not (scope["target_binary"]["sha256"] == v["sha"](data)):
    raise AssertionError()
print("Upper RE-007 vaults", v["sha"](data))
floor = 0x3800000
bounds = {r["start"]: r["end"] for r in v["fde_extents"](data)[1] if r["section"] == ".text"}
windows = {(r["start"], r["end"]): r for r in load_registry(root)["windows"]
           if r["target"] == "node115" and r.get("comparison_mode") != "extent-mismatch"}
decode = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
extents, edges = set(), {}
for key in ("vaults_location_fdes", "vaults_business_fdes"):
    for row in scope[key]:
        start, end = int(row["start"], 16), int(row["end"], 16)
        if start < floor:
            continue
        if not (bounds[start] == end and (start, end) not in extents):
            raise AssertionError()
        extents.add((start, end))
        code = list(decode.disasm_lite(v["va_bytes"](data, start, end-start), start))
        if not (code[-1][0] + code[-1][1] == end):
            raise AssertionError()
        for pc, n, op, arg in code:
            if op != "call" or n != 5 or not arg.startswith("0x"):
                continue
            to = int(arg, 16)
            if to >= floor and to in bounds:
                edges.setdefault((to, bounds[to]), []).append(hex(pc))

for name, group in [("scope", extents), ("direct upper .text FDE destinations", set(edges))]:
    missing = group - windows.keys()
    print(name, len(group), sum(b-a for a,b in group), "bytes, absent", len(missing),
          sum(b-a for a,b in missing), "bytes")
    for a,b in sorted(missing):
        print(hex(a), b-a, *([edges[a,b]] if name != "scope" else []))

#!/usr/bin/env python3
"""Static #115 tracker FDEs, descriptors and all arm offsets. No emulation."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sys

if not __debug__:
    raise SystemExit("Assertions required")
PACKETS = Path(__file__).resolve().parents[1]


def load(name):
    path = PACKETS / ("RE-009-node115-" + name) / "verify.py"
    spec = spec_from_file_location(name.replace("-", "_"), path)
    module = module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


m = load("tracker-map-traversal")
img = m.Image()
records = json.loads((m.HERE / "records.json").read_text(encoding="utf-8"))
for va in (0x4da1ba0, 0x4d9ead0, 0x4da1f60, 0x3c56810, 0x3c5f2f0, 0x3c67a00):
    other = va in m.OTHERS
    fields, dispatch, loop = m.analyse(img, va, m.OTHER_RUNNER if other else m.RUNNER)
    assert fields == records["other_runner_visitors" if other else "visitors"][hex(va)]
    assert {"dispatch": dispatch, "loop": loop} == records["templates"]
    print(f"{va:#x} stride {fields['stride']} value {fields['value_offset']}")

end, digest, insns = img.decode(0x4da3220)
assert digest == records["variants"]["0x4da3220"]["sha256"]
body = {i.address:m.text(i) for i in insns}
assert body[0x4da3439] == "lea rax, [r13 + 0x20]"
assert body[0x4da3442] == "lea rbp, [r13 + 0x20]"
print(f"0x4da3220..{end:#x} register variant, stride 32")
del img

v = load("vtg-record-root")
saved = json.loads((v.HERE / "records.json").read_text(encoding="utf-8"))
st = v.Static()
assert v.sha(st.img.blob) == v.SHA256
static = v.static_records(st)
for key, value in static.items():
    assert value == saved[key], key
print(f"{len(static['instructions'])} record and slot instructions")
del st

p = load("vtg-p-variants")
p.TRAVERSAL_RECORDS = records
p.TRAVERSAL_EMULATION = records["emulation"]
st = p.Static()
assert p.sha(st.img.blob) == p.SHA256
rows, descriptors, beyond = p.build_table(st)
assert p.arms_tsv(rows) == (p.HERE / "arms.tsv").read_text(encoding="utf-8")
mapped = [r for r in rows if all(f[3] != "unmapped" for f in r["fields"])]
assert len(mapped) == 80
print(f"{len(rows)} static P arms, {len(mapped)} use mapped descriptors")

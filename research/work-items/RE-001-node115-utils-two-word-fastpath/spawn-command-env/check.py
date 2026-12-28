"""MIT. RE-001 #3929. Reuse the compilation-only spawn probe."""
import json
import runpy
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/"spawn-signal-exec/check.py"))
check, digest, inputs, builds, prior, compare, imports, target, spawn, env = (
    base[k] for k in "check digest inputs builds prior compare imports target spawn env".split())
ctor, variables = 0x5c94cb0, 0x5c9a710
anchor = 0x5c78cd0
drops = (0x5c75080, 0x5c75360, 0x5c73a20)
helpers = (0x6355830, 0x635de30, 0x141e264, 0x1680cab, 0x5c8b310,
           0x16817e0, 0x5c844a0, 0x5c847a0)
w, native, objects = inputs([ctor, variables, anchor, spawn, *drops, *helpers, 0x141e960, 0x141e540, 0x141e251])
b = target.read_bytes()
rel = {s: v for s, k, v in struct.iter_unpack("<QQq", b[0x6be8:0x16a8b0]) if k == 8}


def slot(a):
    s, = [s for s in rel if rel[s] == a]
    return s


def call(va, expected):
    site = b[va-4096:va-4096+6]
    check(site[:2] == b"\xff\x15" and va+6+struct.unpack_from("<i", site, 2)[0] == slot(expected), "caller")
    print("caller", hex(va), site.hex(), hex(slot(expected)), hex(expected))


call(0x1536230, ctor)
call(0x5c84ab0, variables)
call(0x5c78ce9, 0x141e960)
bindings = imports()
for a in helpers:
    bindings[w[a]["label"].split()[-1]] = ("GOTPCREL", slot(a))
bindings["_RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error"] = ("GOTPCREL", slot(0x141e251))
bindings[".bss."+env["lockname"]] = ("PC32", env["witness"](
    {"fork": bindings["fork"][1]}, native[spawn]))
census = here.parent.parent/"RE-002-node115-thinlto-std-vendor-census/census.json"
records = {x["start"]: x for x in json.loads(census.read_text(encoding="utf-8"))["records"]}
for a in drops:
    check(prior(w[a], len(native[a])) == native[a], "drop peer")
    bindings[".text."+records[a]["symbol"]] = ("PLT32", a)

for a, count in ((ctor, 15), (variables, 29)):
    raw, fields = builds(objects, records[a]["symbol"])
    check(digest(raw) == records[a]["source_body_sha256"], "original compiler section")
    names = {o: n for o, _, n, _ in fields}
    if a == ctor:
        name = names[284]
        check("CString3newRSh" in name, "slice constructor")
        bindings[name] = ("GOTPCREL", slot(0x141e960))
        bad = bytearray(native[a])
        struct.pack_into("<i", bad, 284, slot(0x141e540)-a-288)
        check(bad != native[a], "alternate constructor")
        print("rejected alternate constructor slot", hex(slot(0x141e540)))
    # Validate the previous literal and source-location witnesses by payload.
    row, = [x for x in json.loads(Path(w[a]["evidence"]).read_text(encoding="utf-8"))["records"] if x["start"] == a]
    for f in row["fields"]:
        if f["kind"] != 2:
            continue
        va = f["va"]
        data = f.get("data", va)
        payload = b[data:data+f["length"]]
        check(digest(payload) == f["sha256"], "payload")
        if "suffix" in f:
            tail = bytes.fromhex(f["suffix"])
            matches = [s for s, v in rel.items() if v == data and b[s-8192+8:s-8192+24] == tail]
            check(matches == [va], "unique source location")
        else:
            check(b.count(payload) == 1, "unique literal")
        bindings[names[f["offset"]]] = ("PC32", va)
        print("data", hex(va), hex(data), payload.hex(), f.get("suffix", "literal"))
    compare(w[a], native[a], raw, fields, bindings, count)

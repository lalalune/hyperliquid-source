"""Static comparison of the BTreeMap collector called from the node #115 TWAP map."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path("research/work-items/RE-001-node115-twap-collector-2dafe60")
m = runpy.run_path(str(BASE/"check.py"))
h, last, bp, u = (m[k] for k in ("h", "last", "bp", "u"))
SRC, EV = str(P/"body.bin"), str(P/"comparison.json")
VA = 0x23b1160
SLOTS = {0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df490: 0x141e251, 0x64e5710: 0x4f3e060}
DEST = [0x22c5c60, 0x64df480, 0x1d1e010, 0x64df4a0, 0x26c8c40, 0x64df490,
        0x64e5710, 0x243a630, 0x63f0a50]
ROLES = ["IntoIter", "_rjem_malloc", "bulk_push", "_rjem_sdallocx", "insertion_sort",
         "handle_alloc_error", "driftsort_main", "vec..Vec", "_Unwind_Resume"]


def inspect(directory, image):
    prev = json.loads((BASE/"comparison.json").read_bytes())
    old, = [v for v in prev["helpers"] if v["start"] == VA]
    if not (prev["target_sha256"] == h.SHA256):
        raise AssertionError()
    caller = prev["start"]
    parent = image.body(caller, image.frame(caller)["range"])
    if not (caller == 0x2dafe60 and h.sha(parent) == prev["target_body_sha256"]):
        raise AssertionError()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    sites = [i.address for i in md.disasm(parent, caller)
             if i.mnemonic == "call" and i.op_str == hex(VA)]
    if not (sites == [0x2dafec6]):
        raise AssertionError()
    items = last.functions(directory/"shared")
    (f, obj), = items[old["symbol"]]
    (control, _), = last.functions(directory/"control")[old["symbol"]]
    if not (len(control.body) == 369 and h.sha(control.body) == old["source_sha256"]):
        raise AssertionError()
    if not (control.body[336:341] == bytes.fromhex("e800000000")):
        raise AssertionError()
    if not ("driftsort_main" in control.fields[6]["symbol"] and control.relocations[6]["kind"] == 4):
        raise AssertionError()
    if not (f.body[336:342] == bytes.fromhex("ff1500000000")):
        raise AssertionError()
    frame = image.frame(VA)
    actual = image.body(VA, frame["range"])
    if not (len(f.body) == len(actual) == 370 and h.sha(actual) == old["target_sha256"]):
        raise AssertionError()
    if not (u.differences(obj.frame(f.index, 0), frame) == []):
        raise AssertionError()
    helpers, fields = [], []
    for r, x, role, dest in zip(f.relocations, f.fields, ROLES, DEST, strict=True):
        name = x["symbol"]
        if not name:
            if not (x["value"] == 0):
                raise AssertionError()
            name, = [g.name for group in items.values() for g, o in group
                     if o is obj and g.index == x["section"]]
        if not (role in name and r["addend"] == -4):
            raise AssertionError()
        if not (r["kind"] == (9 if dest in SLOTS else 4)):
            raise AssertionError()
        fields.append(dict(r, symbol=name, destination=dest, resolved=SLOTS.get(dest, dest)))
        if role in ("_rjem_malloc", "_rjem_sdallocx", "handle_alloc_error", "_Unwind_Resume"):
            continue
        a = SLOTS.get(dest, dest)
        g, owner = items[name][0]
        if not (all(t.body == g.body for t, _ in items[name])):
            raise AssertionError()
        tf = image.frame(a)
        code = image.body(a, tf["range"])
        entry = dict(start=a, target_length=len(code), target_sha256=h.sha(code),
                     symbol=name, source_length=len(g.body), source_sha256=h.sha(g.body))
        if len(g.body) == len(code):
            entry.update(comparison=bp.compare(g.body, code, g.relocations),
                         unwind=u.cause(owner.frame(g.index, 0), tf))
        helpers.append(entry)

    if not (len(helpers) == 5):
        raise AssertionError()
    if not (all(row["comparison"]["relocation_qualified"] and row["unwind"] == "equal"
               for row in helpers)):
        raise AssertionError()

    def accepts(code):
        return (len(code) == len(f.body) and bp.compare(f.body, code, fields)["relocation_qualified"]
                and all(VA+x["offset"]+4+struct.unpack_from("<i", code, x["offset"])[0]
                        == x["destination"] for x in fields))

    if not (accepts(actual) and not accepts(actual[:-1]) and not accepts(actual+b"\x00")):
        raise AssertionError()
    if not (not accepts(control.body)):
        raise AssertionError()
    for delta in (-1, 1):
        if not (not accepts(image.body(VA+delta, len(actual)))):
            raise AssertionError()
    for i in range(len(actual)):
        bad = bytearray(actual)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    return f.body, dict(target_sha256=h.SHA256, start=VA, end=VA+len(actual),
                        caller=dict(start=caller, sha256=h.sha(parent), sites=sites),
                        symbol=f.name, target_hex=actual.hex(), target_body_sha256=h.sha(actual),
                        source_body_sha256=h.sha(f.body), comparison=bp.compare(f.body, actual, fields),
                        relocations=fields, helpers=helpers, fde=frame["fde"], cie=frame["cie"].hex(),
                        cfa=frame["cfa"].hex(), lsda=frame["lsda"].hex(), lsda_va=frame["lsda_va"],
                        control=dict(body=control.body.hex(), fields=control.relocations,
                                     symbols=[x["symbol"] for x in control.fields]))

def check_twins(image, doc, body, count):
    # Compare the same compiled function against every equal-size FDE.
    candidates = [va for va, f in image.fdes.items() if f["end"] - va == len(body)]
    matches = [va for va in candidates
               if bp.compare(body, image.body(va, len(body)), doc["relocations"])["relocation_qualified"]]
    if not (len(image.fdes) == 135313 and len(candidates) == count and matches == [doc["start"]]):
        raise AssertionError()
    print(len(image.fdes), "FDEs,", count, "same length, sole qualified match", hex(matches[0]))


def check_prior(doc):
    prior, = [w for w in m["load"]()["windows"] if w["target"] == "node115" and w["start"] == VA]
    if not (prior["end"] == doc["end"]):
        raise AssertionError()
    if not (prior["target_body_sha256"] == doc["target_body_sha256"]):
        raise AssertionError()
    if not (prior["source"]["body_sha256"] == doc["source_body_sha256"]):
        raise AssertionError()


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--check-prior"])):
        raise AssertionError()
    if not (Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()):
        raise AssertionError()
    node = h.Node()
    if not (all(node.pointers[k] == v for k, v in SLOTS.items())):
        raise AssertionError()
    image = u.Image(node.data, u.TARGET_NAMES)
    body, doc = inspect(Path(sys.argv[1]), image)
    if not ((body, doc) == inspect(Path(sys.argv[2]), image)):
        raise AssertionError()
    print("Linux x86-64 #115", h.SHA256)
    check_twins(image, doc, body, 61)
    for name, data in [(SRC, body), (EV, (json.dumps(doc, indent=1)+"\n").encode())]:
        if "--write" in sys.argv:
            Path(name).write_bytes(data)
        if not (Path(name).read_bytes() == data):
            raise AssertionError()
        print(name, h.sha(data))
    c = doc["comparison"]
    print(hex(VA), len(body), c["raw_equal_bytes"], c["equal_non_relocation_bytes"], doc["lsda"])
    for x in doc["helpers"]:
        print(hex(x["start"]), x["source_length"], x["target_length"],
              x.get("comparison", {}).get("relocation_qualified"), x.get("unwind"))
    print("Two builds agree. Shift, end, bit, 369-byte direct call controls passed.")
    if "--check-prior" in sys.argv:
        check_prior(doc)

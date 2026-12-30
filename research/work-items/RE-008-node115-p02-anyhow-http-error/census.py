#!/usr/bin/env python3
"""Compare this packet harness (anyhow::Error::construct::<http::Error>) with #115.

The comparison is RE-008-alt-state-decoders/census.py, limited to the starts in plan.json, plus a check
that the ErrorImpl vtable the function stores is the one for http::Error: its object_ref returns a
dyn Error vtable whose Debug and Display entries are registered http::Error functions.

census.py --write OBJDIR     write bodies.bin and census.json
census.py --verify [--rebuild OBJDIR]
census.py --register
"""
import argparse, glob, importlib.util, json, struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("alt_state_census", HERE.parent / "RE-008-alt-state-decoders/census.py")
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
shared.HERE = HERE
PLAN = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))
STARTS = {int(a, 16) for a in PLAN["starts"]}
base = shared.candidates
# <http::error::Error as Debug>::fmt and <... as Display>::fmt, registered windows (http 0.2.12)
HTTP_ERROR_FMT = (0x2e50480, 0x2e505e0)


def objects(objdir, crate):
    """Post-ThinLTO objects of the harness binary crate itself (the generic is instantiated there)."""
    return [Path(p) for p in sorted(glob.glob(f"{objdir}/{crate}_bin-*.{crate}_bin.*-cgu.*.rcgu.o"))]


def attribution(symbol, plan, text):
    """anyhow generic instantiated for the evm-rpc forwarder 0x17480e0 (published-crate code)."""
    if symbol.startswith("<anyhow::Error>::construct::<http::error::Error>"):
        return "evm-rpc", "vendored-crates"
    return None, None


def vtable_check(t, start):
    """Follow the stored ErrorImpl vtable to the dyn Error vtable and its Debug/Display entries."""
    body = t.read(start, 16)
    assert body[5:8] == bytes.fromhex("488d05"), "lea rax, [rip+vtable]"
    vt = start + 12 + struct.unpack("<i", body[8:12])[0]
    object_ref = t.rel[vt + 8]
    code = t.read(object_ref, 12)
    assert code[:4] == bytes.fromhex("488d4738") and code[4:7] == bytes.fromhex("488d15"), hex(object_ref)
    dyn = object_ref + 11 + struct.unpack("<i", code[7:11])[0]
    fmt = (t.rel[dyn + 24], t.rel[dyn + 32])
    assert fmt == HTTP_ERROR_FMT, [hex(x) for x in fmt]
    return {"errorimpl_vtable": hex(vt), "object_ref": hex(object_ref), "dyn_error_vtable": hex(dyn),
            "debug_display": [hex(x) for x in fmt]}


def write(objdir):
    shared.write(objdir)
    path = HERE / "census.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    t = shared.Target()
    for w in doc["windows"]:
        w["vtable_check"] = vtable_check(t, w["start"])
    path.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")


def verify(objdir=None):
    doc = shared.verify(objdir)
    t = shared.Target()
    for w in doc["windows"]:
        assert w["vtable_check"] == vtable_check(t, w["start"]), hex(w["start"])
    return doc


shared.objects = objects
shared.attribution = attribution
shared.candidates = lambda t, d, crate: {a: v for a, v in base(t, d, crate).items() if a in STARTS}

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="OBJDIR")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="OBJDIR")
    a = p.parse_args()
    if a.write:
        write(a.write)
    if a.register:
        shared.register()
    if a.verify:
        d = verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")

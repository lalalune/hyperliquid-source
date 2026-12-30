#!/usr/bin/env python3
"""Compare this packet harness (serde_json::value::to_raw_value::<Value>, called by jsonrpsee ErrorObject::owned) with #115.

The comparison is RE-008-alt-state-decoders/census.py, limited to the starts in plan.json, plus a check of
the function context: the 128-byte Vec::with_capacity of serde_json::to_vec, the call of the Value serializer
0x173edc0, and the one direct call from ErrorObject::owned::<Value> 0x17023b0.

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
CALLER, CALLER_SITE = 0x17023B0, 0x17023E6   # jsonrpsee ErrorObject::owned::<serde_json::Value> (evm-rpc write forwarder)


def objects(objdir, crate):
    """Post-ThinLTO objects of the harness binary crate itself (the generic is instantiated there)."""
    return [Path(p) for p in sorted(glob.glob("%s/%s_bin-*.%s_bin.*-cgu.*.rcgu.o" % (objdir, crate, crate)))]


def rip(t, at, n):
    """Target of the rip-relative operand of the n-byte instruction at at (displacement in its last 4 bytes)."""
    return at + n + struct.unpack("<i", t.read(at + n - 4, 4))[0]


def context_check(t, start):
    """to_vec's 128-byte buffer, the Value serializer call and the ErrorObject::owned caller."""
    assert t.read(start + 0x11, 5) == bytes.fromhex("bf80000000"), hex(start)      # mov edi, 0x80
    assert t.read(start + 0x16, 2) == bytes.fromhex("ff15"), hex(start)            # call [rip+malloc slot]
    assert t.read(start + 0x4E, 1) == bytes.fromhex("e8"), hex(start)
    ser = rip(t, start + 0x4E, 5)
    assert t.read(CALLER_SITE, 1) == bytes.fromhex("e8") and rip(t, CALLER_SITE, 5) == start, hex(start)
    return dict(value_serializer=hex(ser), caller_site=hex(CALLER_SITE), caller=hex(CALLER))


def write(objdir):
    shared.write(objdir)
    path = HERE / "census.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    t = shared.Target()
    for w in doc["windows"]:
        w["context_check"] = context_check(t, w["start"])
    path.write_text(json.dumps(doc, separators=(",", ":")) + chr(10), encoding="utf-8")


def verify(objdir=None):
    doc = shared.verify(objdir)
    t = shared.Target()
    for w in doc["windows"]:
        assert w["context_check"] == context_check(t, w["start"]), hex(w["start"])
    return doc


def attribution(symbol, plan, text):
    """serde_json generic instantiated for serde_json::Value under the evm-rpc ErrorObject data (published-crate code)."""
    if symbol.startswith("serde_json::raw::to_raw_value::<serde_json::value::Value>"):
        return "evm-rpc", "vendored-crates"
    return None, None


shared.objects = objects
shared.attribution = attribution
shared.candidates = lambda t, d, crate: dict((a, v) for a, v in base(t, d, crate).items() if a in STARTS)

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

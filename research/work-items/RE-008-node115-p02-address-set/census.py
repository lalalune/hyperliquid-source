#!/usr/bin/env python3
"""Compare this packet harness (BTreeSet<alloy Address> visit_seq over a byte sequence) with #115.

The comparison is RE-008-alt-state-decoders/census.py, limited to the starts in plan.json, plus a check
that the element visitor is the alloy-primitives FixedBytes visitor: the out-of-line Visitor::visit_u8 the
function calls reports invalid_type through a visitor vtable whose expecting entry formats the alloy text
"N bytes, represented as a hex string of length 2N, an array of u8, or raw bytes".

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
MEMCMP_GOT = 0x64DFB50
ALLOY_TEXT = b" bytes, represented as a hex string of length "


def objects(objdir, crate):
    """Post-ThinLTO objects of the harness binary crate itself (the generic is instantiated there)."""
    return [Path(p) for p in sorted(glob.glob("%s/%s_bin-*.%s_bin.*-cgu.*.rcgu.o" % (objdir, crate, crate)))]


def rip(t, at, n):
    """Target of the rip-relative operand of the n-byte instruction at at (displacement in its last 4 bytes)."""
    return at + n + struct.unpack("<i", t.read(at + n - 4, 4))[0]


def element_check(t, start):
    """Follow call visit_u8 (start+0x10d) -> visitor vtable -> expecting fn -> its first text piece."""
    call = start + 0x10D
    assert t.read(call, 1) == bytes.fromhex("e8"), hex(call)
    visit_u8 = rip(t, call, 5)
    assert t.read(visit_u8 + 0x20, 3) == bytes.fromhex("488d05"), hex(visit_u8)
    vtable = rip(t, visit_u8 + 0x20, 7)
    expecting = t.rel[vtable + 0x18]
    assert t.read(expecting + 0x34, 3) == bytes.fromhex("488d15"), hex(expecting)
    piece = rip(t, expecting + 0x34, 7)
    text = t.read(piece, 2 + len(ALLOY_TEXT))      # argument marker 0xc0, literal length, literal
    assert text[0] == 0xC0 and text[1] == len(ALLOY_TEXT) and text[2:] == ALLOY_TEXT, text
    return dict(visit_u8=hex(visit_u8), visitor_vtable=hex(vtable), expecting=hex(expecting), text=hex(piece + 2))


def write(objdir):
    shared.write(objdir)
    path = HERE / "census.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    t = shared.Target()
    for w in doc["windows"]:
        w["element_check"] = element_check(t, w["start"])
    path.write_text(json.dumps(doc, separators=(",", ":")) + chr(10), encoding="utf-8")


def verify(objdir=None):
    doc = shared.verify(objdir)
    t = shared.Target()
    for w in doc["windows"]:
        assert w["element_check"] == element_check(t, w["start"]), hex(w["start"])
    return doc


def memcmp20_sites(t):
    """#115 call sites of memcmp(_, _, 20) through the memcmp GOT slot: mov edx, 0x14, then call [rip+X] within 10 bytes."""
    addr, off, size, _ = t.sec[".text"]
    text = t.raw[off:off + size]
    sites, i = 0, text.find(bytes.fromhex("ba14000000"))
    while i >= 0:
        j = text.find(bytes.fromhex("ff15"), i + 5, i + 17)
        if j >= 0 and addr + j + 6 + struct.unpack("<i", text[j + 2:j + 6])[0] == MEMCMP_GOT:
            sites += 1
        i = text.find(bytes.fromhex("ba14000000"), i + 1)
    return sites


def attribution(symbol, plan, text):
    """serde_core impl Deserialize for BTreeSet (published-crate code; its v0 name starts with alloc::)."""
    if "BTreeSet<_> as serde_core::de::Deserialize>::deserialize::SeqVisitor<alloy_primitives::" in symbol:
        return "foundation", "vendored-crates"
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
    p.add_argument("--memcmp20", action="store_true", help="count memcmp(_, _, 20) call sites in #115")
    a = p.parse_args()
    if a.write:
        write(a.write)
    if a.register:
        shared.register()
    if a.memcmp20:
        print("memcmp(_, _, 20) call sites in #115:", memcmp20_sites(shared.Target()))
    if a.verify:
        d = verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")

#!/usr/bin/env python3
"""Compare this packet harness (form_urlencoded 1.2.1 Serializer<url::UrlQuery>::append_pair, url 2.5.4) with #115.

The comparison is RE-008-alt-state-decoders/census.py, limited to the starts in plan.json, plus a check of
the function context: the stores of the "&" separator and of "=", the two calls of form_urlencoded::append_encoded
0x1770ca0 (the free fn append_pair is inlined into the method) and the direct callers of each copy.

census.py --write OBJDIR     write bodies.bin and census.json (OBJDIR = BUILD/target/release/deps)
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
PLAN = json.loads((HERE / "plan.json").read_text())
STARTS = {int(a, 16) for a in PLAN["starts"]}
base = shared.candidates
APPEND_ENCODED = 0x1770CA0   # form_urlencoded 1.2.1 append_encoded, registered by RE-002-node115-rust-tls-runtime-census
CALLERS = {0x17094B0: (0x17491F6,), 0x27400B0: (0x2AE8A30, 0x2CB4240)}   # 0x17491f6 lies in the evm-rpc write-forwarder poll 0x17480e0


def objects(objdir, crate):
    """Post-ThinLTO object of the harness binary crate itself (the generic is instantiated there)."""
    return [Path(p) for p in sorted(glob.glob("%s/%s-*.%s.*-cgu.*.rcgu.o" % (objdir, crate, crate)))]


def rip(t, at, n):
    """Target of the rip-relative operand of the n-byte instruction at at (displacement in its last 4 bytes)."""
    return at + n + struct.unpack("<i", t.read(at + n - 4, 4))[0]


def context_check(t, start):
    """The "&" and "=" byte stores, the two append_encoded calls and the recorded direct callers."""
    assert t.read(start + 0x63, 4) == bytes.fromhex("c6040126"), hex(start)   # mov byte [rcx+rax], 0x26
    assert t.read(start + 0x96, 4) == bytes.fromhex("c604013d"), hex(start)   # mov byte [rcx+rax], 0x3d
    for at in (start + 0x7E, start + 0xB5):
        assert t.read(at, 1) == bytes.fromhex("e8") and rip(t, at, 5) == APPEND_ENCODED, hex(start)
    sites = CALLERS[start]
    for at in sites:
        assert t.read(at, 1) == bytes.fromhex("e8") and rip(t, at, 5) == start, hex(at)
    return dict(append_encoded=hex(APPEND_ENCODED), caller_sites=[hex(a) for a in sites])


def write(objdir):
    shared.write(objdir)
    path = HERE / "census.json"
    doc = json.loads(path.read_text())
    t = shared.Target()
    for w in doc["windows"]:
        w["context_check"] = context_check(t, w["start"])
    path.write_text(json.dumps(doc, separators=(",", ":")) + chr(10))


def verify(objdir=None):
    doc = shared.verify(objdir)
    t = shared.Target()
    for w in doc["windows"]:
        assert w["context_check"] == context_check(t, w["start"]), hex(w["start"])
    return doc


def attribution(symbol, plan, text):
    """form_urlencoded generic instantiated for url::UrlQuery (published-crate code) under the evm-rpc URL builder."""
    if symbol.startswith("<form_urlencoded::Serializer<url::UrlQuery>>::append_pair"):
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

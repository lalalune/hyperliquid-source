#!/usr/bin/env python3
"""Rebuild the jsonrpsee Methods drop harness, report whether node 115 0x174ec20 is relocation-qualified,
and report the sizes of the unmatched neighbours (Refs 3922). MIT."""
import shutil, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402
from byte_progress import compare  # noqa: E402



# Rebuilt by the final harness but NOT matched; reported as negative results, never claimed.
# A leading * makes verify.build match the key as a substring of the symbol.
UNMATCHED = [
    (0x17512C0, 0x175137E, "build_17512c0", "evm-rpc eth_sendRawTransaction module builder"),
    (0x16B4720, 0x16B4826, "*RpcModule$LT$Context$GT$3new17h", "RpcModule::<Ctx>::new"),
    (0x16B3C40, 0x16B3D1D, "*RpcModule$LT$Context$GT$15register_method17h", "RpcModule::<Ctx>::register_method"),
    (0x174D4D0, 0x174D519, "drop_in_place$LT$jsonrpsee_core..server..rpc_module..RpcModule$LT$h17512c0..Ctx$GT$$GT$", "drop_in_place::<RpcModule<Ctx>> (already registered as node115-fde-twin-174d4d0)"),
]


VARIANTS = {
    "final": lambda h: None,
}


def describe(found, data, secs, start, end, key):
    got = verify.pick(found, key)
    if isinstance(got, str):
        return "%s:%s" % (hex(start), got)
    code, rels = got
    tgt = verify.va_bytes(data, secs, start, end - start)
    if len(code) != len(tgt):
        return "%s:%dB!=%dB" % (hex(start), len(code), len(tgt))
    rd = [dict(offset=r[0], type=r[1], addend=r[2], width=4) for r in rels]
    c = compare(code, tgt, rd)
    return "%s:%dB%s" % (hex(start), len(code), "=ok" if c["relocation_qualified"] else " raw_equal %d (not qualified)" % c["raw_equal_bytes"])


def run(name):
    data = verify.BINARY.read_bytes()
    secs = verify.sections(data)
    with tempfile.TemporaryDirectory() as tmp:
        h = Path(tmp) / "harness"
        shutil.copytree(PACKET / "harness", h, ignore=shutil.ignore_patterns("target"))
        VARIANTS[name](h)
        found = verify.build(h, [u[2] for u in UNMATCHED])
    out = [describe(found, data, secs, s, e, k) for s, e, k, typ, callers, note in verify.WINDOWS]
    print("variant %-21s %s" % (name, " ".join(out)))
    if name == "final":
        for s, e, k, what in UNMATCHED:
            print("unmatched %s %s" % (describe(found, data, secs, s, e, k), what))


if __name__ == "__main__":
    for n in sys.argv[1:] or list(VARIANTS):
        run(n)

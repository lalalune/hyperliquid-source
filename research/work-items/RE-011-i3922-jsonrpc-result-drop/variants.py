#!/usr/bin/env python3
"""Rebuild source and dependency variants of the JsonRpcResult drop harness and report whether
node 115 0x174d1d0 and 0x174e3c0 stay relocation-qualified (Refs 3922). MIT."""
import shutil, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402
from byte_progress import compare  # noqa: E402



def cut(tags):
    def apply(h):
        f = h / "src" / "main.rs"
        keep = [l for l in f.read_text().split(chr(10)) if not any(l.endswith("// user:" + t) for t in tags)]
        f.write_text(chr(10).join(keep))
    return apply


# Rebuilt relocation-qualified by the final harness but outside this lane: callers are not in the
# evm-rpc clusters (0x1726490: 0x1726f13, 0x172df73; 0x1717e60: 0x171a144, 0x171a805).
UNCLAIMED = [
    (0x1726490, 0x1726631, "drop_in_place$LT$serde_json..value..Value$GT$", "drop_in_place::<serde_json::Value>, third copy"),
    (0x1717E60, 0x1717F94, "drop_in_place$LT$indexmap..map..IndexMap$LT$alloc..string..String$C$serde_json..value..Value$GT$$GT$", "drop_in_place::<IndexMap<String, Value>>"),
]


def alt(name):
    def apply(h):
        for f in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(h / "alt" / name / f, h / f)
    return apply


VARIANTS = {
    "final": lambda h: None,
    "no_io_user": cut(["io"]),
    "no_value_users": cut(["value"]),
    "no_extra_users": cut(["io", "value"]),
    "indexmap_2_14_2": alt("indexmap_2_14_2"),
    "indexmap_2_7_1": alt("indexmap_2_7_1"),
    "allocator_api2_0_2_21": alt("allocator_api2_0_2_21"),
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
        found = verify.build(h, [u[2] for u in UNCLAIMED])
    out = [describe(found, data, secs, s, e, k) for s, e, k, typ, callers, note in verify.WINDOWS]
    print("variant %-21s %s" % (name, " ".join(out)))
    if name == "final":
        for s, e, k, what in UNCLAIMED:
            print("unclaimed %s %s" % (describe(found, data, secs, s, e, k), what))


if __name__ == "__main__":
    for n in sys.argv[1:] or list(VARIANTS):
        run(n)

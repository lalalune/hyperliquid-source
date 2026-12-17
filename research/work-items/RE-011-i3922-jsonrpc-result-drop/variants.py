#!/usr/bin/env python3
"""Rebuild source variants of the JsonRpcResult drop harness and report whether node 115
0x174d1d0 stays relocation-qualified; also reports the near-miss Value drop 0x174e3c0,
which this packet does not claim (Refs 3922). MIT."""
import shutil, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402
from byte_progress import compare  # noqa: E402

VALUE = "drop_in_place$LT$serde_json..value..Value$GT$"
NEAR = [(0x174E3C0, 0x174E561, VALUE)]


def cut(tags):
    def apply(h):
        f = h / "src" / "main.rs"
        keep = [l for l in f.read_text().split(chr(10)) if not any(l.endswith("// user:" + t) for t in tags)]
        f.write_text(chr(10).join(keep))
    return apply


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
        found = verify.build(h, [k for s, e, k in NEAR])
    out = [describe(found, data, secs, s, e, k) for s, e, k, typ, callers, note in verify.WINDOWS]
    out += ["near " + describe(found, data, secs, s, e, k) for s, e, k in NEAR]
    print("variant %-15s %s" % (name, " ".join(out)))


if __name__ == "__main__":
    for n in sys.argv[1:] or list(VARIANTS):
        run(n)

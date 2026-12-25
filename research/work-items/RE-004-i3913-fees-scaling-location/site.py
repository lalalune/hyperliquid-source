#!/usr/bin/env python3
"""The panic Location 0x6493610 of node #115, from the compiled fees function that uses it.

  site.py               check the stored object against #115 and run the corruption controls (also: --check)
  site.py --rebuild DIR build harness/ in DIR, require the stored object's function and Location, then check

The node binary is read as data. Neither it nor a rebuilt program is ever run or linked.
"""
import argparse
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools").is_dir() and (p / "research").is_dir())
TRIPLE = "x86_64-unknown-linux-gnu"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402

FUNCTION, SIZE, LOCATION = 0x46A6860, 367, 0x6493610
FILE, LINE, COLUMN = b"l1/src/fees/compute.rs", 45, 42
USES = (0x10F, 0x11E, 0x12D)  # fields of the function that hold the address of the Location


def need(ok, why):
    if not ok:
        raise AssertionError(why)


def location(o, rel):
    """(24 bytes with the pointer zero, text it points to) of the constant that a field of the code names."""
    section, at = o.place((rel[0], rel[1], rel[2] + 4))
    raw = o.section(section)[at:at + 24]
    need(len(raw) == 24 and raw[:8] == bytes(8), "the pointer of a Location is a relocation")
    kind, symbol, add = o.relocations(section)[at]
    need(kind == unwind.R_64, "the pointer of a Location is an absolute relocation")
    _, _, home, value, _ = o.syms[symbol]
    text = o.section(home)[value + add:]
    return raw, text[:struct.unpack_from("<Q", raw, 8)[0]]


def compare(image, data):
    """Compare an object with #115; return the compiled code, Location and text."""
    o = unwind.Object(data)
    rows = [(n[0], s, a, z) for n, s, a, z in o.functions() if "scaled" in n[0]]
    need(len(rows) == 1, "one conversion in the object")
    _, section, start, size = rows[0]
    target = image.body(FUNCTION, image.fdes[FUNCTION]["end"] - FUNCTION)
    code, fields = o.body(section, start, size)
    need(size == len(target) == SIZE and unwind.same_code(code, fields, target) and o.relaxed(section, start, code, target), "code")
    need(unwind.cause(o.frame(section, start), image.frame(FUNCTION)) == "equal", "unwind record")
    rels = {at - start: r for at, r in o.relocations(section).items() if start <= at < start + size}
    found = []
    for at in USES:
        need(FUNCTION + at + 4 + struct.unpack_from("<i", target, at)[0] == LOCATION, f"field {at:#x} of #115")
        found.append(location(o, rels[at]))
    need(found[0] == found[1] == found[2], "the three uses name one Location")
    raw, text = found[0]
    need(raw == read(image, LOCATION, 24), "the 24 bytes of the Location")
    need((text, *struct.unpack_from("<II", raw, 16)) == (FILE, LINE, COLUMN), "file, line and column")
    need(read(image, pointer(image), len(text)) == text, "the file name in #115")
    return code, raw, text


def pointer(image):
    """The address that #115 stores in the Location at load time."""
    for offset, size in [(o, n) for kind, _, o, n in SECTIONS if kind == 4]:
        for at, info, add in struct.iter_unpack("<QQq", image.data[offset:offset + size]):
            if at == LOCATION:
                need(info == unwind.R_RELATIVE, "relocation of the Location")
                return add
    raise AssertionError("the Location has no relocation in #115")


def sections_of(data):
    """(type, address, file offset, size) of the sections."""
    table, = struct.unpack_from("<Q", data, 40)
    width, count = struct.unpack_from("<HH", data, 58)
    rows = [struct.unpack_from("<IIQQQQ", data, table + i * width) for i in range(count)]
    return [(kind, address, offset, size) for _, kind, _, address, offset, size in rows]


def read(image, at, size):
    """Bytes of #115 at an address outside the code."""
    for kind, address, offset, length in SECTIONS:
        if kind != 8 and address and address <= at and at + size <= address + length:
            return image.data[offset + at - address:offset + at - address + size]
    raise AssertionError(f"{at:#x} is not in the file")


def controls(image, data):
    o, bad = unwind.Object(data), []
    n, section, start, size = next((n, s, a, z) for n, s, a, z in o.functions() if "scaled" in n[0])
    code, fields = o.body(section, start, size)
    skip = {i for at, w in fields for i in range(at, at + w)}
    base = o.sh[section][4] + start
    bad += [base + i for i in range(size) if i not in skip]  # every byte of the code outside the fields
    rel = o.relocations(section)[start + USES[0]]
    home, at = o.place((rel[0], rel[1], rel[2] + 4))
    bad += [o.sh[home][4] + at + i for i in range(24)]  # every byte of the Location
    _, symbol, add = o.relocations(home)[at]
    text = o.sh[o.syms[symbol][2]][4] + o.syms[symbol][3] + add
    bad += [text + i for i in range(len(FILE))]  # every byte of the file name
    for i in bad:
        changed = bytearray(data)
        changed[i] ^= 1
        try:
            compare(image, bytes(changed))
        except (AssertionError, ValueError):
            continue
        raise AssertionError(f"a changed byte at {i:#x} of the object was accepted")
    return len(bad)


def rebuild(folder):
    shutil.rmtree(folder / "t", ignore_errors=True)
    j = f"target.{TRIPLE}.jemalloc."  # nothing is linked, so the C library of jemalloc is not built
    env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS=f"-Csave-temps -Clinker={shutil.which('true')}")
    subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--locked", "--target", TRIPLE, "--manifest-path",
                    str(HERE / "harness/Cargo.toml"), "--target-dir", str(folder / "t"), "--config", j + 'rustc-link-lib=["jemalloc"]',
                    "--config", j + 'rustc-cfg=["prefixed"]'], env=env, check=True)
    hits = []
    for path in sorted((folder / "t" / TRIPLE / "release/deps").glob("*.rcgu.o")):
        data = path.read_bytes()
        if data[:4] == b"\x7fELF" and any("scaled" in n for names, *_ in unwind.Object(data).functions() for n in names):
            hits.append(data)
    need(len(hits) == 1, "one rebuilt object with the conversion")
    return hits[0]


def main():
    global SECTIONS
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="the default")
    ap.add_argument("--rebuild", type=Path, metavar="DIR")
    args = ap.parse_args()
    image = unwind.load_target()
    SECTIONS = sections_of(image.data)
    stored = (HERE / "scaled.o").read_bytes()
    if args.rebuild:
        need(compare(image, rebuild(args.rebuild.resolve())) == compare(image, stored), "the rebuilt function and Location are not the stored ones")
        print("the rebuild gives the stored function and Location")
    _, raw, text = compare(image, stored)
    print(f"{FUNCTION:#x}: {SIZE} bytes equal outside 8 relocation fields, unwind record equal")
    print(f"{LOCATION:#x}: {len(raw)} bytes equal, {text.decode()}:{LINE}:{COLUMN}, named by {len(USES)} fields of the compiled function")
    print(f"{controls(image, stored)} changed objects rejected")


if __name__ == "__main__":
    main()

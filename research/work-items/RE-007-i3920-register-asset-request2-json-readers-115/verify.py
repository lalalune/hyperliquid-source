#!/usr/bin/env python3
"""RE-007 #3920: the two JSON readers of RegisterAssetRequest2 in node #115, from source.

Default run: checks the committed bodies against #115 without building.
--rebuild:   builds both images and requires the committed bodies again;
             symbols may rename one to one, because their hashes hold the checkout path.
--write:     builds and writes bodies.bin and records.json.
The captured binary is read as data and never executed.
"""
import argparse
import glob
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
PACKET = HERE.name
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "register_asset_request2_json"

# image, start, end, and where #115 has each function the reader calls by name.
SPECS = [
    ("first", 0x1F3DFB0, 0x1F3F217, {
        "__FieldVisitor": 0x2882E00, "MarginMode": 0x2925500, "deserialize_string": 0x1E41B20,
        "peek_error": 0x1D75420, "peek_invalid_type": 0x1D76FD0, "invalid_length": 0x2CF1300,
        "7end_map": 0x1D77B70, "7end_seq": 0x1D77CF0, "has_next_key": 0x1DB9350,
        "has_next_element": 0x1DBE700, "12fix_position": 0x2CF8390, "Error6custom": 0x2E31FB0,
        "PhantomDatah": 0x1DF1480, "deserialize_u32": 0x1D77470}),
    ("second", 0x4061E10, 0x40630C4, {
        "__FieldVisitor": 0x46924F0, "MarginMode": 0x3C418A0, "deserialize_string": 0x3FD60A0,
        "peek_error": 0x3EF1A90, "peek_invalid_type": 0x3EF2AB0, "invalid_length": 0x45A8F80,
        "7end_map": 0x3EF34A0, "7end_seq": 0x3EF3560, "has_next_key": 0x3F479F0,
        "has_next_element": 0x3F4CB30, "12fix_position": 0x4671240, "Error6custom": 0x46F32C0,
        "PhantomDatah": 0x3F86140, "deserialize_u32": 0x3EF32A0}),
]
NAMES = ["coin", "szDecimals", "oraclePx", "marginTableId", "marginMode"]
EXPECTING = b"struct RegisterAssetRequest2 with 5 elements"
PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX = 2, 4, 9, 41, 42


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(b):
    return hashlib.sha256(b).hexdigest()


class Image:
    """The parts of the #115 file this check reads."""

    def __init__(self):
        self.data = TARGET.read_bytes()
        require(digest(self.data) == TARGET_SHA256, "this is not node #115")
        sys.path.insert(0, str(ROOT / "tools"))
        from fde_extents import fde_extents
        self.fdes = {e["start"]: e["end"] for e in fde_extents(self.data)[1]}
        d = self.data
        phoff, = struct.unpack_from("<Q", d, 32)
        phentsize, phnum = struct.unpack_from("<HH", d, 54)
        self.loads = []
        for i in range(phnum):
            kind, _, off, va, _, size, _, _ = struct.unpack_from("<IIQQQQQQ", d, phoff + i * phentsize)
            if kind == 1:
                self.loads.append((va, va + size, off))
        shoff, = struct.unpack_from("<Q", d, 40)
        shentsize, shnum, _ = struct.unpack_from("<HHH", d, 58)
        self.relative = {}
        for i in range(shnum):
            _, kind, _, _, off, size, _, _, _, each = struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize)
            if kind == 4:
                for pos in range(off, off + size, each):
                    at, info, addend = struct.unpack_from("<QQq", d, pos)
                    if info & 0xFFFFFFFF == 8:
                        self.relative[at] = addend

    def read(self, va, n):
        for lo, hi, off in self.loads:
            if lo <= va and va + n <= hi:
                return self.data[off + va - lo:off + va - lo + n]
        raise ValueError(f"{va:#x} is not in the file")


def functions(obj):
    """Each function of an object file: name, body, [(offset, kind, symbol, addend)]."""
    shoff, = struct.unpack_from("<Q", obj, 40)
    each, count, names_at = struct.unpack_from("<HHH", obj, 58)
    sh = [struct.unpack_from("<IIQQQQIIQQ", obj, shoff + i * each) for i in range(count)]
    names = obj[sh[names_at][4]:sh[names_at][4] + sh[names_at][5]]
    section = lambda i: names[sh[i][0]:names.index(b"\0", sh[i][0])].decode()
    table = next(s for s in sh if s[1] == 2)
    strings = sh[table[6]]
    text = obj[strings[4]:strings[4] + strings[5]]
    symbols = []
    for pos in range(table[4], table[4] + table[5], 24):
        name, info, _, where, value, size = struct.unpack_from("<IBBHQQ", obj, pos)
        symbols.append((text[name:text.index(b"\0", name)].decode(errors="replace"), info, where, value, size))
    rows = {}
    for s in sh:
        if s[1] == 4:
            for pos in range(s[4], s[4] + s[5], 24):
                off, info, addend = struct.unpack_from("<QQq", obj, pos)
                name, info2, where, value, _ = symbols[info >> 32]
                if info2 & 0xF == 3:  # a section symbol: a function has a section of its own, named after it
                    name = section(where) if section(where).startswith(".text.") else f"data {section(where)}"
                rows.setdefault(s[7], []).append((off, info & 0xFFFFFFFF, name, addend))
    for name, info, where, value, size in symbols:
        if info & 0xF == 2 and 0 < where < count and value == 0 and sh[where][5] == size:
            yield name, obj[sh[where][4]:sh[where][4] + size], sorted(rows.get(where, []))


def build(base):
    """Both images, built from this directory. Returns {image: (symbol, body, relocations)}."""
    lock = (HERE / "Cargo.lock").read_text()
    require("registry+" not in lock, "the lock file names a registry")
    out = {}
    for image, start, end, _ in SPECS:
        target = base / f"target-{image}"
        env = dict(os.environ, CARGO_HOME=str(base / "cargo-home"), CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0")
        cmd = ["cargo", "+1.95.0", "rustc", "--manifest-path", str(HERE / "Cargo.toml"), "--offline",
               "--locked", "--release", "--target-dir", str(target)]
        if image == "second":
            cmd += ["--features", "second"]
        cmd += ["--", "-Csave-temps", "-Clinker=true"]
        (base / "cargo-home").mkdir(exist_ok=True)
        subprocess.run(cmd, cwd=str(HERE), env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        found = []
        for path in sorted(glob.glob(str(target / f"release/deps/{CRATE}-*.rcgu.o"))):
            if "no-opt" in path:
                continue
            obj = Path(path).read_bytes()
            if obj[:4] != b"\x7fELF":
                continue
            for name, body, rows in functions(obj):
                if "deserialize_struct" in name and "RegisterAssetRequest2" in name and "__Visitor" in name and len(body) > 200:
                    found.append((name, body, rows))
        require(len(found) == 1, f"{image}: {len(found)} candidate functions")
        out[image] = found[0]
    return out


def compare(image_name, start, end, expected, body, rows, target):
    """One built body against #115. Returns the facts printed and recorded."""
    size = end - start
    require(target.fdes.get(start) == end, f"{start:#x}..{end:#x} is not one FDE of #115")
    require(len(body) == size, f"{image_name}: built {len(body)} bytes, #115 has {size}")
    theirs = target.read(start, size)
    masked = set()
    for off, kind, name, addend in rows:
        require(kind in (PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX) and 0 <= off <= size - 4,
                f"{image_name}: relocation kind {kind} at +{off:#x}")
        require(not masked & set(range(off, off + 4)), "relocations overlap")
        masked.update(range(off, off + 4))
    different = [i for i in range(size) if i not in masked and body[i] != theirs[i]]
    require(not different, f"{image_name}: {len(different)} bytes differ outside relocations, first +{different[0]:#x}" if different else "")
    # Where each relocated field points in #115, and that one symbol always means one place.
    place, back, through_slot = {}, {}, 0
    for off, kind, name, addend in rows:
        value = struct.unpack_from("<i", theirs, off)[0]
        where = start + off + value - addend
        if kind in (GOTPCREL, GOTPCRELX, REX_GOTPCRELX):
            require(where in target.relative, f"{image_name}: +{off:#x} is not a filled slot in #115")
            where = target.relative[where]
            through_slot += 1
        if name.startswith("data "):
            continue  # data of the build's own: only the texts required below are compared
        require(place.setdefault(name, where) == where, f"{image_name}: {name[:60]} has two places")
        require(back.setdefault(where, name) == name, f"{image_name}: {where:#x} has two names")
    named = {}
    for part, address in expected.items():
        hits = {where for name, where in place.items() if part in name and where in target.fdes}
        require(hits == {address}, f"{image_name}: {part} is at {sorted(map(hex, hits))}, not {address:#x}")
        named[part] = address
    functions_called = sorted(where for where in place.values() if where in target.fdes)
    # The field names the reader reports as missing or repeated, read from #115.
    seen = set()
    for off, kind, name, addend in rows:
        if kind == PC32 and body[off - 3:off - 1] in (b"\x48\x8d", b"\x4c\x8d"):
            where = start + off + struct.unpack_from("<i", theirs, off)[0] - addend
            for text in NAMES:
                try:
                    if target.read(where, len(text)) == text.encode():
                        seen.add(text)
                except ValueError:
                    pass
    require(seen == set(NAMES), f"{image_name}: field names found: {sorted(seen)}")
    # What a short array is told it should have been: a relocated pair of pointer and length in #115.
    expecting = 0
    for off, kind, name, addend in rows:
        if kind == PC32 and name.startswith("data "):
            pair = start + off + 4 + struct.unpack_from("<i", theirs, off)[0]
            if pair in target.relative and target.read(pair + 8, 8) == len(EXPECTING).to_bytes(8, "little"):
                expecting += target.read(target.relative[pair], len(EXPECTING)) == EXPECTING
    require(expecting >= 1, f"{image_name}: no operand names {EXPECTING.decode()!r}")
    return dict(image=image_name, start=start, end=end, length=size, relocations=len(rows),
                bytes_outside_relocations=size - len(masked),
                raw_equal=sum(1 for i in range(size) if body[i] == theirs[i]),
                through_slot=through_slot, symbols=len(place), functions_called=[hex(v) for v in functions_called],
                named={k: hex(v) for k, v in sorted(named.items())}, expecting_operands=expecting,
                body_sha256=digest(body), target_body_sha256=digest(theirs))


def committed():
    meta = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_212_2034)
    bodies = (HERE / "bodies.bin").read_bytes()
    require(meta["target_sha256"] == TARGET_SHA256 and digest(bodies) == meta["bodies_sha256"], "records and bodies disagree")
    return meta, bodies


def rows_of(record):
    return [(r["offset"], r["kind"], r["symbol"], r["addend"]) for r in record["relocations"]]


def same_relocations(built, kept):
    """Equal offsets, kinds and addends, and symbols that rename one to one.

    Symbol names hold hashes of the checkout path, so the text is equal only in the directory of --write.
    """
    there, back = {}, {}
    return len(built) == len(kept) and all(
        (x[0], x[1], x[3]) == (y[0], y[1], y[3])
        and there.setdefault(x[2], y[2]) == y[2] and back.setdefault(y[2], x[2]) == x[2]
        for x, y in zip(built, kept))


def check(target):
    meta, bodies = committed()
    require(len(meta["records"]) == len(SPECS), "one record for each image")
    facts = []
    for (image, start, end, expected), record in zip(SPECS, meta["records"]):
        require((record["start"], record["end"]) == (start, end), "record order")
        body = bodies[record["offset"]:record["offset"] + record["length"]]
        got = compare(image, start, end, expected, body, rows_of(record), target)
        require(got["body_sha256"] == record["body_sha256"] and got["target_body_sha256"] == record["target_body_sha256"], "digests")
        facts.append(got)
    return meta, bodies, facts


def controls(target, meta, bodies):
    """Changes that the comparison has to refuse."""
    image, start, end, expected = SPECS[0]
    record = meta["records"][0]
    body = bodies[record["offset"]:record["offset"] + record["length"]]
    rows = rows_of(record)
    masked = {i for r in rows for i in range(r[0], r[0] + 4)}
    free = next(i for i in range(len(body)) if i not in masked)
    changed = bytearray(body)
    changed[free] ^= 1
    call = next(i for i, r in enumerate(rows) if "deserialize_string" in r[2])
    other = next(r for r in rows if "MarginMode" in r[2])
    swapped = list(rows)
    swapped[call] = (rows[call][0], rows[call][1], other[2], other[3])
    second = SPECS[1]
    cases = [
        ("one byte outside every relocation changed", lambda: compare(image, start, end, expected, bytes(changed), rows, target)),
        ("one relocation left out", lambda: compare(image, start, end, expected, body, rows[1:], target)),
        ("the extent one byte short", lambda: compare(image, start, end - 1, expected, body[:-1], rows, target)),
        ("a call to the string reader named as the margin mode reader", lambda: compare(image, start, end, expected, body, swapped, target)),
        ("the first image's body against the second image's function", lambda: compare(second[0], second[1], second[2], second[3], body, rows, target)),
        ("the field visitor expected at another address", lambda: compare(image, start, end, dict(expected, __FieldVisitor=0x2882D20), body, rows, target)),
    ]
    refused = []
    for what, run in cases:
        try:
            run()
        except ValueError as why:
            refused.append((what, str(why)[:90]))
        else:
            raise AssertionError("accepted: " + what)
    return refused


def show(facts):
    for f in facts:
        print(f"{f['image']} image {f['start']:#x}..{f['end']:#x}: {f['length']} bytes, "
              f"{f['bytes_outside_relocations']} outside {f['relocations']} relocations all equal, {f['raw_equal']} equal as they stand")
        print(f"  {f['symbols']} symbols each at one place of #115 and no place under two names; "
              f"{len(f['functions_called'])} are functions; {f['through_slot']} fields go through a filled slot")
        print("  by name: " + ", ".join(f"{k} {v}" for k, v in f["named"].items()))
        print(f"  {f['expecting_operands']} operands point at the text {EXPECTING.decode()!r} of #115, and the five field names are read from #115")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    target = Image()
    if args.write or args.rebuild:
        with tempfile.TemporaryDirectory(prefix="rar2-") as base:
            built = build(Path(base))
    if args.write:
        bodies, records = bytearray(), []
        for image, start, end, expected in SPECS:
            name, body, rows = built[image]
            got = compare(image, start, end, expected, body, rows, target)
            records.append(dict(id=f"node115-i3920-register-asset-request2-json-{start:x}", image=image, symbol=name,
                                start=start, end=end, offset=len(bodies), source_offset=len(bodies), length=len(body),
                                body_sha256=got["body_sha256"], source_body_sha256=got["body_sha256"],
                                target_body_sha256=got["target_body_sha256"],
                                relocations=[dict(offset=o, width=4, kind=k, symbol=n, addend=a) for o, k, n, a in rows]))
            bodies.extend(body)
        (HERE / "bodies.bin").write_bytes(bytes(bodies))
        (HERE / "records.json").write_text(json.dumps(dict(schema_version=1, packet=PACKET, target="node115",
                                                             target_sha256=TARGET_SHA256, bodies_sha256=digest(bytes(bodies)),
                                                             total_bytes=len(bodies), records=records), indent=1) + "\n")
    meta, bodies, facts = check(target)
    print(f"node #115 {TARGET_SHA256}")
    show(facts)
    if args.rebuild:
        for image, start, end, expected in SPECS:
            record = next(r for r in meta["records"] if r["image"] == image)
            require(digest(built[image][1]) == record["body_sha256"], f"{image}: the build differs from the committed body")
            require(same_relocations(built[image][2], rows_of(record)), f"{image}: the build's relocations differ")
            compare(image, start, end, expected, built[image][1], built[image][2], target)
        print("rebuilt both images from this directory: the same bodies and relocations as committed")
    refused = controls(target, meta, bodies)
    for what, why in refused:
        print(f"control refused: {what}")
    print(f"{sum(f['length'] for f in facts)} bytes in {len(facts)} functions; {len(refused)} controls refused")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""RE-002 #11390: the alloc `bulk_push` body at #115 0x3593650, rebuilt from the Rust 1.95.0 sysroot.

Default run: checks the committed bodies against #115 without building.
--rebuild:   builds the harness and requires the committed bodies again;
             symbols may rename one to one, because their hashes hold the checkout path.
--write:     builds and writes bodies.bin and records.json.
The captured binary is read as data and never executed. Nothing of the harness is run either.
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
BIN = "bulk_push_3593650_bin"
KEY = "bulk_push_3593650_lib7standin3Key"

# role, part of the symbol, #115 start. Only the first is registered by this packet.
# The other two are already registered by other packets and are compared here as support:
# they are the caller of 0x3593650 and the ordering of the same key.
SPECS = [
    ("bulk_push", "9bulk_push", 0x3593650),
    ("bulk_build", "27bulk_build_from_sorted_iter", 0x38FFFF0),
    ("insert_tail", "11insert_tail", 0x4363500),
]
# Where #115 has what the three functions reach by name.
PLACES = {
    "_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635DE30, "18handle_alloc_error": 0x141E251,
    "9panicking5panic": 0x1680E60, "13unwrap_failed": 0x1680C10, "9bulk_push": 0x3593650,
}
IMPORTS = {"memmove", "memcpy", "memcmp", "_Unwind_Resume"}
PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX, ABS64 = 2, 4, 9, 41, 42, 1


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def text_at(blob, at):
    return blob[at:blob.index(b"\0", at)].decode(errors="replace")


class Image:
    """The parts of the #115 file this check reads."""

    def __init__(self):
        self.data = d = TARGET.read_bytes()
        require(digest(d) == TARGET_SHA256, "this is not node #115")
        sys.path.insert(0, str(ROOT / "tools"))
        from fde_extents import fde_extents
        self.fdes = {e["start"]: e["end"] for e in fde_extents(d)[1]}
        phoff, = struct.unpack_from("<Q", d, 32)
        phentsize, phnum = struct.unpack_from("<HH", d, 54)
        self.loads = []
        for i in range(phnum):
            kind, _, off, va, _, size, _, _ = struct.unpack_from("<IIQQQQQQ", d, phoff + i * phentsize)
            if kind == 1:
                self.loads.append((va, va + size, off))
        shoff, = struct.unpack_from("<Q", d, 40)
        shentsize, shnum, _ = struct.unpack_from("<HHH", d, 58)
        sh = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize) for i in range(shnum)]
        self.relative, self.imported = {}, {}
        for s in sh:
            if s[1] != 4:
                continue
            symbols, strings = sh[s[6]], sh[sh[s[6]][6]]
            for pos in range(s[4], s[4] + s[5], s[9]):
                at, info, addend = struct.unpack_from("<QQq", d, pos)
                if info & 0xFFFFFFFF == 8:
                    self.relative[at] = addend
                elif info >> 32:
                    name, = struct.unpack_from("<I", d, symbols[4] + (info >> 32) * 24)
                    self.imported[at] = text_at(d, strings[4] + name).split("@")[0]

    def read(self, va, n):
        for lo, hi, off in self.loads:
            if lo <= va and va + n <= hi:
                return self.data[off + va - lo:off + va - lo + n]
        raise ValueError(f"{va:#x} is not in the file")

    def stub(self, va):
        """The import a procedure-linkage stub jumps through, or None."""
        for at in (va, va + 4):  # with or without endbr64
            if self.read(at, 2) == b"\xff\x25":
                return self.imported.get(at + 6 + struct.unpack("<i", self.read(at + 2, 4))[0])
        return None


def functions(obj, wanted):
    """Each function of an object file whose name `wanted` accepts: name, body, relocations.

    A relocation is (offset, kind, symbol, addend, constant). `constant` is None for code, and for data
    it is the bytes of the object's own constant from the referenced position to the end of its section,
    with the pointer fields inside it followed one level: [bytes, [(offset, pointed bytes)]].
    """
    shoff, = struct.unpack_from("<Q", obj, 40)
    each, count, names_at = struct.unpack_from("<HHH", obj, 58)
    sh = [struct.unpack_from("<IIQQQQIIQQ", obj, shoff + i * each) for i in range(count)]
    names = obj[sh[names_at][4]:sh[names_at][4] + sh[names_at][5]]
    section = lambda i: text_at(names, sh[i][0])
    content = lambda i: obj[sh[i][4]:sh[i][4] + sh[i][5]] if sh[i][1] != 8 else b""
    table = next(s for s in sh if s[1] == 2)
    strings = sh[table[6]]
    symbols = []
    for pos in range(table[4], table[4] + table[5], 24):
        name, info, _, where, value, size = struct.unpack_from("<IBBHQQ", obj, pos)
        symbols.append((text_at(obj, strings[4] + name), info, where, value, size))
    raw = {}
    for s in sh:
        if s[1] == 4:
            for pos in range(s[4], s[4] + s[5], 24):
                off, info, addend = struct.unpack_from("<QQq", obj, pos)
                raw.setdefault(s[7], []).append((off, info & 0xFFFFFFFF, info >> 32, addend))

    def constant(where, at):
        pointers = []
        for off, kind, index, addend in sorted(raw.get(where, [])):
            if off >= at:
                require(kind == ABS64, f"constant relocation kind {kind}")
                _, _, to, value, _ = symbols[index]
                pointers.append((off - at, content(to)[value + addend:]))
        return [content(where)[at:], pointers]

    for name, info, where, value, size in symbols:
        if info & 0xF == 2 and 0 < where < count and value == 0 and sh[where][5] == size and wanted(name):
            rows = []
            for off, kind, index, addend in sorted(raw.get(where, [])):
                symbol, info2, to, at, _ = symbols[index]
                data = None
                if 0 < to < count and not section(to).startswith(".text"):
                    require(kind == PC32, f"data reached by relocation kind {kind}")
                    data = constant(to, at + addend + 4)
                    symbol = f"data {section(to)}"
                elif info2 & 0xF == 3:
                    symbol = section(to)
                rows.append((off, kind, symbol, addend, data))
            yield name, obj[sh[where][4]:sh[where][4] + size], rows


def build(base):
    """The harness, built from this directory. Returns {role: (symbol, body, relocations)}."""
    lock = (HERE / "harness/Cargo.lock").read_text()
    require("registry+" not in lock, "the lock file names a registry")
    (base / "cargo-home").mkdir(exist_ok=True)
    env = dict(os.environ, CARGO_HOME=str(base / "cargo-home"), CARGO_INCREMENTAL="0",
               RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
    cmd = ["cargo", "+1.95.0", "build", "--manifest-path", str(HERE / "harness/Cargo.toml"), "--offline", "--locked",
           "--release", "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(base / "target")]
    subprocess.run(cmd, cwd=str(HERE / "harness"), env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    found = {role: [] for role, _, _ in SPECS}
    for path in sorted(glob.glob(str(base / f"target/x86_64-unknown-linux-gnu/release/deps/{BIN}-*.rcgu.o"))):
        obj = Path(path).read_bytes()
        if "no-opt" in path or obj[:4] != b"\x7fELF":
            continue
        for name, body, rows in functions(obj, lambda name: KEY in name and any(part in name for _, part, _ in SPECS)):
            found[next(role for role, part, _ in SPECS if part in name)].append((name, body, rows))
    for role, hits in found.items():
        require(len(hits) == 1, f"{role}: {len(hits)} candidate functions")
    return {role: hits[0] for role, hits in found.items()}


def compare(role, start, body, rows, target):
    """One built body against #115. Returns the facts printed and recorded."""
    end = target.fdes.get(start)
    require(end is not None, f"{start:#x} does not start an FDE of #115")
    size = end - start
    require(len(body) == size, f"{role}: built {len(body)} bytes, #115 has {size}")
    theirs = target.read(start, size)
    masked = set()
    for off, kind, name, addend, data in rows:
        require(kind in (PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX) and 0 <= off <= size - 4,
                f"{role}: relocation kind {kind} at +{off:#x}")
        require(not masked & set(range(off, off + 4)), "relocations overlap")
        masked.update(range(off, off + 4))
    different = [i for i in range(size) if i not in masked and body[i] != theirs[i]]
    require(not different, f"{role}: {len(different)} bytes differ outside relocations, first +{different[0]:#x}" if different else "")
    place, back, named, imports, constants, through_slot = {}, {}, {}, set(), 0, 0
    for off, kind, name, addend, data in rows:
        where = start + off + struct.unpack_from("<i", theirs, off)[0] - addend
        if kind in (GOTPCREL, GOTPCRELX, REX_GOTPCRELX):
            through_slot += 1
            if where in target.imported:
                require(name in IMPORTS and target.imported[where] == name,
                        f"{role}: +{off:#x} goes through the slot of {target.imported[where]}, the build names {name[:40]}")
                imports.add(name)
                continue
            require(where in target.relative, f"{role}: +{off:#x} is not a filled slot in #115")
            where = target.relative[where]
        if data is not None:
            mine, pointers = data
            fields = {i for at, _ in pointers for i in range(at, at + 8)}
            there = target.read(where, len(mine))
            require(all(mine[i] == there[i] for i in range(len(mine)) if i not in fields),
                    f"{role}: the constant at +{off:#x} differs from #115 at {where:#x}")
            for at, pointed in pointers:
                require(where + at in target.relative, f"{role}: the constant at {where:#x} has no pointer at +{at}")
                length, = struct.unpack_from("<Q", mine, at + 8)  # every pointer here starts a (pointer, length) text
                require(target.read(target.relative[where + at], length) == pointed[:length],
                        f"{role}: the text behind the constant at {where:#x} differs")
            constants += 1
            continue
        if name in IMPORTS:
            require(target.stub(where) == name, f"{role}: +{off:#x} does not reach the stub of {name}")
            imports.add(name)
            continue
        require(where in target.fdes, f"{role}: +{off:#x} reaches {where:#x}, which starts no function")
        require(place.setdefault(name, where) == where, f"{role}: {name[:60]} has two places")
        require(back.setdefault(where, name) == name, f"{role}: {where:#x} has two names")
        parts = [part for part in PLACES if part in name]
        require(len(parts) == 1 and PLACES[parts[0]] == where, f"{role}: {name[:60]} is at {where:#x}")
        named[parts[0]] = where
    return dict(role=role, start=start, end=end, length=size, relocations=len(rows),
                bytes_outside_relocations=size - len(masked),
                raw_equal=sum(1 for i in range(size) if body[i] == theirs[i]),
                through_slot=through_slot, constants=constants, imports=sorted(imports),
                named={k: hex(v) for k, v in sorted(named.items())},
                body_sha256=digest(body), target_body_sha256=digest(theirs))


def committed():
    meta = json.loads((HERE / "records.json").read_text())
    bodies = (HERE / "bodies.bin").read_bytes()
    require(meta["target_sha256"] == TARGET_SHA256 and digest(bodies) == meta["bodies_sha256"], "records and bodies disagree")
    return meta, bodies


def rows_of(record):
    out = []
    for r in record["relocations"]:
        data = None
        if "constant" in r:
            data = [bytes.fromhex(r["constant"]), [(at, bytes.fromhex(text)) for at, text in r["pointers"]]]
        out.append((r["offset"], r["kind"], r["symbol"], r["addend"], data))
    return out


def same_relocations(built, kept):
    """Equal offsets, kinds, addends and constants, and symbols that rename one to one.

    Symbol names hold hashes of the checkout path, so the text is equal only in the directory of --write.
    """
    there, back = {}, {}
    if len({x[0] for x in built}) != len(built) or len({y[0] for y in kept}) != len(kept):
        return False
    return len(built) == len(kept) and all(
        (x[0], x[1], x[3]) == (y[0], y[1], y[3]) and (x[4] is None) == (y[4] is None)
        and (x[4] is None or (x[4][0] == y[4][0] and [tuple(p) for p in x[4][1]] == [tuple(p) for p in y[4][1]]))
        and there.setdefault(x[2], y[2]) == y[2] and back.setdefault(y[2], x[2]) == x[2]
        for x, y in zip(built, kept))


def all_records(meta):
    return meta["records"] + meta["support"]


def check(target):
    meta, bodies = committed()
    require(len(meta["records"]) == 1 and len(meta["support"]) == len(SPECS) - 1, "one registered record and two of support")
    facts = []
    for (role, _, start), record in zip(SPECS, all_records(meta)):
        require((record["role"], record["start"]) == (role, start), "record order")
        body = bodies[record["source_offset"]:record["source_offset"] + record["length"]]
        got = compare(role, start, body, rows_of(record), target)
        require(got["end"] == record["end"] and got["body_sha256"] == record["source_body_sha256"]
                and got["target_body_sha256"] == record["target_body_sha256"], "digests")
        facts.append(got)
    # The matched caller calls the function this packet registers, by the name of the built body.
    push, caller = meta["records"][0], meta["support"][0]
    calls = [r["symbol"] for r in caller["relocations"] if r["kind"] == PLT32 and "9bulk_push" in r["symbol"]]
    require(calls == [push["symbol"]], "the caller does not call the registered body")
    return meta, bodies, facts


def controls(target, meta, bodies):
    """Changes that the comparison has to refuse."""
    record = meta["records"][0]
    role, start = record["role"], record["start"]
    body = bodies[record["source_offset"]:record["source_offset"] + record["length"]]
    rows = rows_of(record)
    masked = {i for r in rows for i in range(r[0], r[0] + 4)}
    changed = bytearray(body)
    changed[next(i for i in range(len(body)) if i not in masked)] ^= 1
    malloc = next(i for i, r in enumerate(rows) if r[2] == "_rjem_malloc")
    renamed = list(rows)
    renamed[malloc] = rows[malloc][:2] + ("_rjem_sdallocx",) + rows[malloc][3:]
    imported = next(i for i, r in enumerate(rows) if r[2] == "memmove")
    other_import = list(rows)
    other_import[imported] = rows[imported][:2] + ("memcpy",) + rows[imported][3:]
    constant = next(i for i, r in enumerate(rows) if r[4] is not None)
    spoiled = list(rows)
    spoiled[constant] = rows[constant][:4] + ([bytes([rows[constant][4][0][0] ^ 1]) + rows[constant][4][0][1:], rows[constant][4][1]],)
    caller = meta["support"][0]
    caller_body = bodies[caller["source_offset"]:caller["source_offset"] + caller["length"]]
    cases = [
        ("one byte outside every relocation changed", lambda: compare(role, start, bytes(changed), rows, target)),
        ("one relocation left out", lambda: compare(role, start, body, rows[1:], target)),
        ("the body one byte short", lambda: compare(role, start, body[:-1], rows, target)),
        ("a call to the allocator named as the release", lambda: compare(role, start, body, renamed, target)),
        ("memmove named as memcpy", lambda: compare(role, start, body, other_import, target)),
        ("one byte of a referenced constant changed", lambda: compare(role, start, body, spoiled, target)),
        ("the caller's body against the registered function", lambda: compare(role, start, caller_body, rows_of(caller), target)),
        ("the registered body against the neighbouring bulk_push 0x3592d90", lambda: compare(role, 0x3592D90, body, rows, target)),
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
        print(f"{f['role']} {f['start']:#x}..{f['end']:#x}: {f['length']} bytes, {f['bytes_outside_relocations']} outside "
              f"{f['relocations']} relocations all equal, {f['raw_equal']} equal as they stand")
        print(f"  by name: " + ", ".join(f"{k} {v}" for k, v in f["named"].items()) + f"; imports {', '.join(f['imports']) or 'none'}")
        print(f"  {f['through_slot']} fields go through a slot; {f['constants']} referenced constants equal #115")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    target = Image()
    if args.write or args.rebuild:
        with tempfile.TemporaryDirectory(prefix="bulk-push-") as base:
            built = build(Path(base))
    if args.write:
        bodies, records = bytearray(), []
        for role, _, start in SPECS:
            name, body, rows = built[role]
            got = compare(role, start, body, rows, target)
            relocations = []
            for off, kind, symbol, addend, data in rows:
                row = dict(offset=off, width=4, kind=kind, symbol=symbol, addend=addend)
                if data is not None:
                    row.update(constant=data[0].hex(), pointers=[[at, text.hex()] for at, text in data[1]])
                relocations.append(row)
            records.append(dict(id=f"node115-i11390-btree-set-{role.replace('_', '-')}-{start:x}", role=role, symbol=name,
                                start=start, end=got["end"], source_offset=len(bodies), length=len(body),
                                source_body_sha256=got["body_sha256"], target_body_sha256=got["target_body_sha256"],
                                relocations=relocations))
            bodies.extend(body)
        (HERE / "bodies.bin").write_bytes(bytes(bodies))
        (HERE / "records.json").write_text(json.dumps(dict(
            schema_version=1, packet=PACKET, target="node115", target_sha256=TARGET_SHA256,
            bodies_sha256=digest(bytes(bodies)), total_bytes=len(bodies), records=records[:1], support=records[1:]), indent=1) + "\n")
    meta, bodies, facts = check(target)
    print(f"node #115 {TARGET_SHA256}")
    show(facts)
    print("the matched caller 0x38ffff0 calls the registered body by its built name, and #115 has that call at 0x3593650")
    if args.rebuild:
        for (role, _, start), record in zip(SPECS, all_records(meta)):
            require(digest(built[role][1]) == record["source_body_sha256"], f"{role}: the build differs from the committed body")
            require(same_relocations(built[role][2], rows_of(record)), f"{role}: the build's relocations differ")
            compare(role, start, built[role][1], built[role][2], target)
        print("rebuilt the harness from this directory: the same bodies and relocations as committed")
    refused = controls(target, meta, bodies)
    for what, why in refused:
        print(f"control refused: {what}")
    print(f"registered: {facts[0]['length']} bytes in 1 function; support: {sum(f['length'] for f in facts[1:])} bytes in "
          f"{len(facts) - 1} functions registered elsewhere; {len(refused)} controls refused")


if __name__ == "__main__":
    main()

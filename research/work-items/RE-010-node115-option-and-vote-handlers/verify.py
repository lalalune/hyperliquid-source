#!/usr/bin/env python3
"""Compare the option handler and the vote handler of node #115 with rebuilt Rust, for all three routers."""
import importlib.util
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("option_vote_base", ITEMS / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d, u, require = base.d, base.u, base.require
DATA, PLT, GOT = base.DATA, base.PLT, base.GOT
SOURCES = ("options.rs", "vote.rs", "types.rs")


def vote(tree, ring, release, location):
    return [("clone_subtree", PLT, tree), ("VecDeque", PLT, ring), ("apply", GOT, (0x64e50e8, 0x36c93c0)),
            ("due", GOT, (0x64e50f0, 0x36c8780)), ("5probe6settle", PLT, 0x3688f90), ("drop_in_place", PLT, release),
            ("anon.", DATA, location), ("unwrap_failed", GOT, (0x64df830, 0x1680c10))]


def options(search):
    return [("memcmp", GOT, (0x64dfb50, "memcmp")), ("binary_search_by", PLT, search)]


# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x2bde430: ("set_options", "5probe11set_options", options(0x24cd450)),
    0x54a6c40: ("set_options", "5probe11set_options", options(0x57f8ff0)),
    0x54a6e70: ("set_options", "5probe11set_options", options(0x57f8ff0)),
    0x2399040: ("vote", "5probe4vote", vote(0x245deb0, 0x24ea0d0, 0x2c94f00, 0x64304c0)),
    0x53445f0: ("vote", "5probe4vote", vote(0x52396c0, 0x583a870, 0x5630000, 0x64a3eb8)),
    0x5344800: ("vote", "5probe4vote", vote(0x52396c0, 0x583a870, 0x5630000, 0x64a3eb8)),
}
COPIES = {0x54a6e70: "recording", 0x5344800: "recording"}


def compile_sources():
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline", "-p", "probe"],
                       cwd=base.HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps")))
        deps = tmp / "deps/release/deps"
        lib, = deps.glob("libtikv_jemallocator-*.rlib")
        for root in ("options.rs", "vote.rs"):
            for copy in sorted(set(map(base.copy_of, TARGETS))):
                out = tmp / copy / root.removesuffix(".rs")
                out.mkdir(parents=True)
                for name in (root, "types.rs"):
                    (out / name).write_bytes((HERE / name).read_bytes())
                subprocess.run(["rustc", "+1.95.0", *base.FLAGS, "--cfg", copy, "-Awarnings", "-L",
                                f"dependency={deps}", "--extern", f"tikv_jemallocator={lib}", root], cwd=out, check=True)
                objects = [d.Object(p.read_bytes()) for p in sorted(out.glob("probe.*.rcgu.o"))
                           if p.read_bytes()[:4] == b"\x7fELF"]
                rows += [dict(row, copy=copy) for obj in objects for row in functions(objects, obj, root)]
    return rows


def functions(objects, obj, root):
    patterns = {pattern for _, pattern, _ in TARGETS.values()}
    rows = []
    for symbol, index, value, size in obj.functions:
        if value or not any(re.search(p + "17h", symbol) for p in patterns):
            continue
        section = obj.sections[index]["name"]
        (_, body, _, cie, cfi, lsda), = [r for r in u.object_frames(obj, {size}) if r[0] == symbol]
        found = list(obj.relocations(section))
        rows.append(dict(source=root, symbol=symbol.split(".llvm.")[0], body=body.hex(),
                         relocations=[dict(offset=p, width=4, kind=k, symbol=re.sub(r"\.llvm\.\d+$", "", s), addend=a)
                                      for p, k, s, a in found],
                         locations=[location(objects, s) for _, k, s, _ in found if k == DATA],
                         cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex()))
    return rows


def location(objects, label):
    """Read a panic location: the path text, then its length, line and column."""
    name = ".data.rel.ro." + label
    obj = next(o for o in objects if name in o.data)
    (at, info, addend), = struct.iter_unpack("<QQq", obj.data[".rela" + name])
    raw = obj.data[name]
    require((at, info & 0xffffffff, raw[:8], len(raw)) == (0, 1, bytes(8), 24), "panic location")
    text, index, value, _ = obj.symbols[info >> 32]
    if not index:  # LLVM may keep the text in the object of another codegen unit.
        obj, index, value = next((o, i, v) for o in objects for n, i, v, _ in o.symbols if n == text and i)
    size, = struct.unpack_from("<Q", raw, 8)
    path = obj.data[obj.sections[index]["name"]][value+addend:value+addend+size]
    return dict(path=path.hex(), rest=raw[8:].hex())


def place(frames, names, stubs, start, plan, row):
    body, fields = bytes.fromhex(row["body"]), row["relocations"]
    relative = frames.image.relative()
    require(len(fields) == len(plan), "operand count")
    locations = iter(row["locations"])
    placed = bytearray(body)
    for field, (part, kind, where) in zip(fields, plan, strict=True):
        require(part in field["symbol"] and field["kind"] in ((9, 41, 42) if kind == GOT else (kind,))
                and field["addend"] == -4, f"operand {field['symbol']}")
        if kind == GOT:
            address, held = where
            require((names if isinstance(held, str) else relative).get(address) == held, "GOT slot")
        elif kind == DATA:
            address, own = where, next(locations)
            path, rest = bytes.fromhex(own["path"]), bytes.fromhex(own["rest"])
            require(frames.read(address + 8, 16) == rest and len(path) == rest[0], "panic location")
            require(frames.read(relative[address], len(path)) == path, "panic path")
        else:
            address = where
            require(address in frames.at, "callee start")
        pos = field["offset"]
        require(body[pos:pos+4] == bytes(4), "object operand")
        struct.pack_into("<i", placed, pos, address - 4 - start - pos)
    return bytes(placed)


# The shared check() and main() use these.
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY, base.COPIES = HERE, SOURCES, TARGETS, {}, COPIES
base.compile_sources, base.place = compile_sources, place
check = base.check

if __name__ == "__main__":
    base.main()

#!/usr/bin/env python3
"""Compare seven request wrappers and one key selector of node #115 with rebuilt Rust."""
import importlib.util
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("wrappers2_base", ITEMS / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d, u, require = base.d, base.u, base.require
DATA, PLT, GOT = base.DATA, base.PLT, base.GOT
SOURCES = ("main.rs", "inner.rs", "types.rs")
LOCATION = ["/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs", 306, 46]


def display(inner):
    return [("malloc", GOT, (0x64df480, 0x6355830)), ("memcpy", GOT, (0x64df508, "memcpy")),
            ("display_inner", PLT, inner), ("handle_error", GOT, (0x64df498, 0x141e264))]


def sign(clone_subtree, location):
    return [("clone_subtree", PLT, clone_subtree), ("sign_inner", GOT, (0x64e6d50, 0x44d69f0)),
            ("anon.", DATA, location), ("unwrap_failed", GOT, (0x64df830, 0x1680c10))]


def status(insert):
    return [("memcmp", GOT, (0x64dfb50, "memcmp")), ("6insert", PLT, insert)]


# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x2392200: ("display_name-direct", "5probe12display_name", display(0x2c76380)),
    0x532ff90: ("display_name-timed", "5probe12display_name", display(0x560d850)),
    0x285e5c0: ("sub_spot_transfer", "5probe17sub_spot_transfer",
                [("7account", PLT, 0x2a8a770), ("7account", PLT, 0x2a8a770), ("sub_spot_inner", PLT, 0x2c032c0)]),
    0x296e160: ("sign_validators-direct", "5probe15sign_validators", sign(0x246add0, 0x64304c0)),
    0x58c2cc0: ("sign_validators-timed", "5probe15sign_validators", sign(0x523bda0, 0x64a3eb8)),
    0x2b91050: ("l1_status-direct", "5probe16l1_status_direct", status(0x2dbf9f0)),
    0x58c1540: ("l1_status-timed", "5probe15l1_status_timed", status(0x4dd8960)),
    0x285e480: ("liquidator_keys", "5probe15liquidator_keys",
                [("find_dex", GOT, (0x64e6a68, 0x446af70)), ("insert_entry", PLT, 0x26d5bb0),
                 ("drop", PLT, 0x2474630), base.RESUME, base.CLEANUP]),
}


def compile_sources():
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline", "-p", "probe"],
                       cwd=base.HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps")))
        deps = tmp / "deps/release/deps"
        lib, = deps.glob("libtikv_jemallocator-*.rlib")
        rows = []
        for copy in sorted(set(map(base.copy_of, TARGETS))):
            out = tmp / copy
            out.mkdir()
            for name in SOURCES:
                (out / name).write_bytes((HERE / name).read_bytes())
            subprocess.run(["rustc", "+1.95.0", *base.FLAGS, "--cfg", copy, "-Awarnings", "-L", f"dependency={deps}",
                            "--extern", f"tikv_jemallocator={lib}", "main.rs"], cwd=out, check=True)
            objects = [d.Object(p.read_bytes()) for p in sorted(out.glob("probe.*.rcgu.o"))
                       if p.read_bytes()[:4] == b"\x7fELF"]
            rows += [dict(row, copy=copy) for obj in objects for row in functions(objects, obj)]
    return rows


def functions(objects, obj):
    patterns = {pattern for _, pattern, _ in TARGETS.values()}
    rows = []
    for symbol, index, value, size in obj.functions:
        if value or not any(re.search(p + "17h", symbol) for p in patterns):
            continue
        section = obj.sections[index]["name"]
        (_, body, _, cie, cfi, lsda), = [r for r in u.object_frames(obj, {size}) if r[0] == symbol]
        found = list(obj.relocations(section))
        rows.append(dict(source="main.rs", symbol=symbol.split(".llvm.")[0], body=body.hex(),
                         relocations=[dict(offset=p, width=4, kind=k, symbol=re.sub(r"\.llvm\.\d+$", "", s), addend=a)
                                      for p, k, s, a in found],
                         locations=[location(objects, s) for _, k, s, _ in found if k == DATA],
                         cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex()))
    return rows


def constant(objects, label):
    """Find a data constant. LLVM may keep it in the object of another codegen unit."""
    names = [label] if label.startswith(".") else [f".{kind}.{label}" for kind in ("data.rel.ro", "rodata")]
    (obj, section), = [(o, n) for o in objects for n in names if n in o.data]
    return obj, section


def location(objects, label):
    """Decode the core::panic::Location that an operand refers to."""
    obj, section = constant(objects, label)
    (pos, info, addend), = struct.iter_unpack("<QQq", obj.data[".rela" + section])
    name, index, value, _ = obj.symbols[info >> 32]
    size, line, column = struct.unpack("<QII", obj.data[section][8:24])
    require((pos, info & 0xffffffff) == (0, 1) and len(obj.data[section]) == 24, "object location")
    if index:  # merged strings: the path starts at the symbol value plus the addend
        text = obj.data[obj.sections[index]["name"]][value+addend:]
    else:
        owner, where = constant(objects, name)
        text = owner.data[where][addend:]
    return [text[:size].decode(), line, column]


def place(frames, names, stubs, start, plan, row):
    body, fields = bytes.fromhex(row["body"]), row["relocations"]
    relative = frames.image.relative()
    require(len(fields) == len(plan), "operand count")
    require(row["locations"] == [LOCATION for _, kind, _ in plan if kind == DATA], "object location")
    placed = bytearray(body)
    for field, (part, kind, where) in zip(fields, plan, strict=True):
        require(part in field["symbol"] and field["kind"] in ((9, 41, 42) if kind == GOT else (kind,))
                and field["addend"] == -4, f"operand {field['symbol']}")
        if kind == GOT:
            address, held = where
            require((names if isinstance(held, str) else relative).get(address) == held, "GOT slot")
        else:
            address = stubs[where] if isinstance(where, str) else where
        if kind == PLT and not isinstance(where, str):
            require(address in frames.at, "callee start")
        if kind == DATA:
            size, line, column = struct.unpack("<QII", frames.read(address + 8, 16))
            require([frames.read(relative[address], size).decode(), line, column] == LOCATION, "node location")
        pos = field["offset"]
        require(body[pos:pos+4] == bytes(4), "object operand")
        struct.pack_into("<i", placed, pos, address - 4 - start - pos)
    return bytes(placed)


# The shared check() and main() use these.
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY = HERE, SOURCES, TARGETS, {}
base.compile_sources, base.place = compile_sources, place
check = base.check

if __name__ == "__main__":
    base.main()

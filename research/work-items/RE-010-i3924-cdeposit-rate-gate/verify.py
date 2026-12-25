#!/usr/bin/env python3
"""Compare the rate-limited cdeposit wrappers of node #115 with rebuilt Rust."""
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("rate_gate_wrappers", ITEMS / "RE-010-node115-request-wrappers-2/verify.py")
wrappers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrappers)
base, d, require = wrappers.base, wrappers.d, wrappers.require
imports, check = base.imports, base.check
DATA, PLT, GOT = base.DATA, base.PLT, base.GOT
SOURCES = ("main.rs", "gate.rs", "inner.rs", "types.rs")
ONCE = ["/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs", 219, 20]

DROP, GET = ("drop_in_place", PLT, 0x5630000), ("3get", PLT, 0x4ef4480)
CALL = ("Once", GOT, (0x64df9f0, 0x5c87d50))
VTABLE, PLACE = ("anon.", DATA, 0x64aa698), ("anon.", DATA, 0x64aa6c0)
DEFAULT = ("DEFAULT", GOT, (0x64e71a8, 0x64fd9b0))
ENTRY, OR_DEFAULT = ("5entry", PLT, 0x4ef46d0), ("10or_default", PLT, 0x582c0a0)
RECORD = ("record", GOT, (0x64e5130, 0x420bdc0))
RESUME, CLEANUP = ("_Unwind_Resume", PLT, "_Unwind_Resume"), ("panic_in_cleanup", GOT, (0x64df4c0, 0x1680cab))


def limited(inner, begin, end):
    deposit = ("13deposit_inner", PLT, inner)
    return [DROP, GET, DEFAULT, VTABLE, PLACE, CALL, ENTRY, OR_DEFAULT, RECORD, deposit,
            ("5begin", PLT, begin), deposit, ("3end", PLT, end), ENTRY, OR_DEFAULT, DROP, RESUME, CLEANUP]


# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x55fbc70: ("deposit", "5probe7deposit", limited(0x5597270, 0x5588f30, 0x55883a0)),
    0x55fbfe0: ("deposit", "5probe7deposit", limited(0x55976a0, 0x5588d90, 0x5588670)),
}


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
        for copy in ("timed", "recording"):
            out = tmp / copy
            out.mkdir()
            for name in SOURCES:
                (out / name).write_bytes((HERE / name).read_bytes())
            subprocess.run(["rustc", "+1.95.0", *base.FLAGS, "--cfg", copy, "-Awarnings", "-L", f"dependency={deps}",
                            "--extern", f"tikv_jemallocator={lib}", "main.rs"], cwd=out, check=True)
            objects = [d.Object(p.read_bytes()) for p in sorted(out.glob("probe.*.rcgu.o"))
                       if p.read_bytes()[:4] == b"\x7fELF"]
            rows += [dict(r, copy=copy) for obj in objects for r in wrappers.functions(objects, obj)]
    return rows


def constant(objects, label):
    """Decode a data operand: a panic location, or the closure vtable that LazyLock passes to Once."""
    obj, section = wrappers.constant(objects, label)
    if len(obj.data[section]) == 24:
        return wrapped_location(objects, label)
    require(len(obj.data[section]) == 40 and [pos for pos, *_ in obj.relocations(section)] == [24, 32], "vtable")
    return ["vtable", *struct.unpack("<3Q", obj.data[section][:24])]


def place(frames, names, stubs, start, plan, row):
    body, fields = bytes.fromhex(row["body"]), row["relocations"]
    relative, data, placed = frames.image.relative(), iter(row["locations"]), bytearray(body)
    require(len(fields) == len(plan), "operand count")
    for field, (part, kind, where) in zip(fields, plan, strict=True):
        require(part in field["symbol"] and field["kind"] in ((9, 41, 42) if kind == GOT else (kind,))
                and field["addend"] == -4, f"operand {field['symbol']}")
        address = where
        if kind == GOT:
            address, held = where
            require((names if isinstance(held, str) else relative).get(address) == held, "GOT slot")
        elif isinstance(where, str):
            address = stubs[where]
        elif kind == PLT:
            require(address in frames.at, "callee start")
        elif address == VTABLE[2]:
            require(next(data) == ["vtable", *struct.unpack("<3Q", frames.read(address, 24))] == ["vtable", 0, 8, 8]
                    and all(relative[address + at] in frames.at for at in (24, 32)), "vtable")
        else:
            size, line, column = struct.unpack("<QII", frames.read(address + 8, 16))
            path = frames.read(relative[address], size).decode()
            require(next(data) == [path, line, column] == ONCE, "location")
        pos = field["offset"]
        require(body[pos:pos+4] == bytes(4), "object operand")
        struct.pack_into("<i", placed, pos, address - 4 - start - pos)
    return bytes(placed)


def constant(objects, label):
    """Decode a data operand: a panic location, or the closure vtable that LazyLock passes to Once."""
    obj, section = wrappers.constant(objects, label)
    if len(obj.data[section]) == 24:
        return wrapped_location(objects, label)
    require(len(obj.data[section]) == 40 and [pos for pos, *_ in obj.relocations(section)] == [24, 32], "vtable")
    return ["vtable", *struct.unpack("<3Q", obj.data[section][:24])]


def place(frames, names, stubs, start, plan, row):
    body, fields = bytes.fromhex(row["body"]), row["relocations"]
    relative, data, placed = frames.image.relative(), iter(row["locations"]), bytearray(body)
    require(len(fields) == len(plan), "operand count")
    for field, (part, kind, where) in zip(fields, plan, strict=True):
        require(part in field["symbol"] and field["kind"] in ((9, 41, 42) if kind == GOT else (kind,))
                and field["addend"] == -4, f"operand {field['symbol']}")
        address = where
        if kind == GOT:
            address, held = where
            require((names if isinstance(held, str) else relative).get(address) == held, "GOT slot")
        elif isinstance(where, str):
            address = stubs[where]
        elif kind == PLT:
            require(address in frames.at, "callee start")
        elif address == VTABLE[2]:
            require(next(data) == ["vtable", *struct.unpack("<3Q", frames.read(address, 24))] == ["vtable", 0, 8, 8]
                    and all(relative[address + at] in frames.at for at in (24, 32)), "vtable")
        else:
            size, line, column = struct.unpack("<QII", frames.read(address + 8, 16))
            path = frames.read(relative[address], size).decode()
            require(next(data) == [path, line, column] == ONCE, "location")
        pos = field["offset"]
        require(body[pos:pos+4] == bytes(4), "object operand")
        struct.pack_into("<i", placed, pos, address - 4 - start - pos)
    return bytes(placed)


wrapped_location = wrappers.location
wrappers.location, wrappers.TARGETS = constant, TARGETS
base.COPIES = {0x55fbc70: "recording", 0x55fbfe0: "timed"}
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY = HERE, SOURCES, TARGETS, {}
base.compile_sources, base.place = compile_sources, place

if __name__ == "__main__":
    base.main()

#!/usr/bin/env python3
"""Compare the class-gated wrappers of node #115 with rebuilt Rust."""
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("gated_wrappers", ITEMS / "RE-010-node115-request-wrappers-2/verify.py")
wrappers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrappers)
base, d, require = wrappers.base, wrappers.d, wrappers.require
imports, check = base.imports, base.check
DATA, PLT, GOT = base.DATA, base.PLT, base.GOT
SOURCES = ("main.rs", "gate.rs", "inner.rs", "types.rs")
ONCE = ["/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs", 219, 20]

GET, CALL = ("3get", PLT, 0x4ef4480), ("Once", GOT, (0x64df9f0, 0x5c87d50))
VTABLE, PLACE = ("anon.", DATA, 0x64aa698), ("anon.", DATA, 0x64aa6c0)
DEFAULT = ("DEFAULT", GOT, (0x64e71a8, 0x64fd9b0))
SLOW = [VTABLE, PLACE, CALL]
PARSE = ("parse", GOT, (0x64e0b88, 0x150d640))


def gated(inner, *before):
    return [GET, DEFAULT, *SLOW, *before, ("_inner", PLT, inner)]


COPY = [("malloc", GOT, (0x64df480, 0x6355830)), ("memcpy", GOT, (0x64df508, "memcpy"))]
RELEASE = [("sdallocx", GOT, (0x64df4a0, 0x635de30)), ("handle_error", GOT, (0x64df498, 0x141e264))]


def direct(inner, *before):
    return [("7account", PLT, 0x2a8a770), *before, ("_inner", PLT, inner)]


def twice(inner):
    # The second look-up keeps the default's address in a register, but the first one reloads it.
    return [GET, DEFAULT, DEFAULT, *SLOW, GET, *SLOW, ("_inner", PLT, inner)]


# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x52563e0: ("deploy", "5probe6deploy", gated(0x55b2720, ("convert", PLT, 0x5201f30))),
    0x52562e0: ("deploy", "5probe6deploy", gated(0x55aca20, ("convert", PLT, 0x5201f30))),
    0x534b0f0: ("class_transfer", "5probe14class_transfer", gated(0x54f3980)),
    0x534b280: ("class_transfer", "5probe14class_transfer", gated(0x54f3b50)),
    0x239d920: ("class_transfer", "5probe14class_transfer", direct(0x2c037a0)),
    0x5344a10: ("sub_transfer", "5probe12sub_transfer", twice(0x54ece10)),
    0x5344c00: ("sub_transfer", "5probe12sub_transfer", twice(0x54ed5f0)),
    0x2457b20: ("usd_send", "5probe8usd_send", [*direct(0x2bfb080, *COPY), *RELEASE]),
    0x59d7b80: ("usd_send", "5probe8usd_send", [*gated(0x54e1a00, *COPY), *RELEASE]),
    0x59d7d80: ("usd_send", "5probe8usd_send", [*gated(0x54e21b0, *COPY), *RELEASE]),
    0x534aef0: ("sub_spot_transfer", "5probe17sub_spot_transfer", twice(0x54f34a0)),
    0x534acf0: ("sub_spot_transfer", "5probe17sub_spot_transfer", twice(0x54f3230)),
    0x59d97f0: ("send_asset", "5probe10send_asset", gated(0x54eca90, PARSE)),
    0x59d99d0: ("send_asset", "5probe10send_asset", gated(0x54ec710, PARSE)),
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
        for copy in ("direct", "timed", "recording"):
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
base.COPIES = dict.fromkeys((0x52562e0, 0x5344c00, 0x534acf0, 0x534b280, 0x59d7d80, 0x59d97f0), "recording")
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY = HERE, SOURCES, TARGETS, {}
base.compile_sources, base.place = compile_sources, place

if __name__ == "__main__":
    base.main()

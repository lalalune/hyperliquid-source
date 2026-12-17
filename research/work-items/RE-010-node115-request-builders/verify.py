#!/usr/bin/env python3
"""Compare the request-building wrappers of node #115 with rebuilt Rust."""
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("request_builders", ITEMS / "RE-010-node115-request-wrappers-2/verify.py")
wrappers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wrappers)
base, d, require = wrappers.base, wrappers.d, wrappers.require
imports, check = base.imports, base.check
PLT, GOT = base.PLT, base.GOT
SOURCES = ("main.rs", "inner.rs", "types.rs")
DROP = ("drop_in_place", PLT, 0x44e0810)
RESOLVE = ("resolve", GOT, (0x64e7b78, 0x3c4a730))
MEMCPY = ("memcpy", GOT, (0x64df508, "memcpy"))


def number(submit):
    return "number_request", "5probe14number_request", [DROP, DROP, ("6submit", PLT, submit)]


def text(parse, submit):
    return "text_request", "5probe12text_request", [("5parse", PLT, parse), MEMCPY, ("6submit", PLT, submit)]


def name(rename):
    return "name_request", "5probe12name_request", [("6rename", PLT, rename), RESOLVE]


# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x2c33690: number(0x2c343b0),
    0x55772d0: number(0x557ac40),
    0x55770e0: number(0x55788e0),
    0x246ce50: text(0x2c36330, 0x2c343b0),
    0x59da7b0: text(0x557cfa0, 0x557ac40),
    0x59da5e0: text(0x557d3e0, 0x55788e0),
    0x2c74a70: name(0x2c74e40),
    0x560a360: name(0x560a550),
    0x560a170: name(0x560ada0),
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


def place(frames, names, stubs, start, plan, row):
    body, fields = bytes.fromhex(row["body"]), row["relocations"]
    relative, placed = frames.image.relative(), bytearray(body)
    require(len(fields) == len(plan), "operand count")
    for field, (part, kind, where) in zip(fields, plan, strict=True):
        require(part in field["symbol"] and field["kind"] in ((9, 41, 42) if kind == GOT else (kind,))
                and field["addend"] == -4, f"operand {field['symbol']}")
        address = where
        if kind == GOT:
            address, held = where
            require((names if isinstance(held, str) else relative).get(address) == held, "GOT slot")
        else:
            require(address in frames.at, "callee start")
        pos = field["offset"]
        require(body[pos:pos+4] == bytes(4), "object operand")
        struct.pack_into("<i", placed, pos, address - 4 - start - pos)
    return bytes(placed)


wrappers.TARGETS = TARGETS
base.COPIES = dict.fromkeys((0x55770e0, 0x560a170, 0x59da5e0), "recording")
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY = HERE, SOURCES, TARGETS, {}
base.compile_sources, base.place = compile_sources, place

if __name__ == "__main__":
    base.main()

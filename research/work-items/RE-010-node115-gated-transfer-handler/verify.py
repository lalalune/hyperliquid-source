#!/usr/bin/env python3
"""Compare the gated transfer handler of node #115, direct copy, with rebuilt Rust."""
import importlib.util
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("gated_transfer_base", ITEMS / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d, u, require = base.d, base.u, base.require
PLT, GOT = base.PLT, base.GOT
SOURCES = ("transfer.rs",)

FREE = ("_rjem_sdallocx", GOT, (0x64df4a0, 0x635de30))
DATA = base.DATA
# The address constant. The code reads its first 16 and its last four bytes.
SYSTEM, VALUE, READS = 0x7c87ef, bytes([0x22]) * 20, (-4, 12)

# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x283ca00: ("send", "5probe4send", [
        ("7callees7account", PLT, 0x2a8a770), ("7callees8transfer", PLT, 0x2bfd360), FREE,
        ("7callees6SYSTEM", DATA, SYSTEM), ("7callees6SYSTEM", DATA, SYSTEM),
        ("7callees9is_system", PLT, 0x4200d90), ("drop_in_place", PLT, 0x292e720), base.RESUME, base.CLEANUP]),
}
COPIES = {}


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
        for root in SOURCES:
            for copy in sorted(set(map(base.copy_of, TARGETS))):
                out = tmp / copy / root.removesuffix(".rs")
                out.mkdir(parents=True)
                (out / root).write_bytes((HERE / root).read_bytes())
                subprocess.run(["rustc", "+1.95.0", *base.FLAGS, "--cfg", copy, "-Awarnings", "-L",
                                f"dependency={deps}", "--extern", f"tikv_jemallocator={lib}", root], cwd=out, check=True)
                objects = [d.Object(p.read_bytes()) for p in sorted(out.glob("probe.*.rcgu.o"))
                           if p.read_bytes()[:4] == b"\x7fELF"]
                rows += [dict(row, copy=copy) for obj in objects for row in functions(obj, root, objects)]
    return rows


def functions(obj, root, objects):
    patterns = {pattern for _, pattern, _ in TARGETS.values()}
    rows = []
    for symbol, index, value, size in obj.functions:
        if value or not any(re.search(p + "17h", symbol) for p in patterns):
            continue
        section = obj.sections[index]["name"]
        (_, body, _, cie, cfi, lsda), = [r for r in u.object_frames(obj, {size}) if r[0] == symbol]
        found = list(obj.relocations(section))
        constants = {}
        for label in {s for _, k, s, _ in found if k == DATA}:
            # Another codegen unit defines the constant.
            name = label.split(".llvm.")[0]
            held, = {v for o in objects for n, v in o.data.items() if name in n and not n.startswith(".rela")}
            constants[re.sub(r"\.llvm\.\d+$", "", label)] = held.hex()
        rows.append(dict(source=root, constants=constants, symbol=symbol.split(".llvm.")[0], body=body.hex(),
                         relocations=[dict(offset=p, width=4, kind=k, symbol=re.sub(r"\.llvm\.\d+$", "", s), addend=a)
                                      for p, k, s, a in found],
                         cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex()))
    return rows


def place(frames, names, stubs, start, plan, row):
    body, fields = bytes.fromhex(row["body"]), row["relocations"]
    relative = frames.image.relative()
    require(len(fields) == len(plan), "operand count")
    reads = [f for f in fields if f["kind"] == DATA]
    require(tuple(f["addend"] for f in reads) == READS, "constant reads")
    require(all(bytes.fromhex(row["constants"][f["symbol"]]) == VALUE for f in reads), "object constant")
    require(frames.read(SYSTEM, len(VALUE)) == VALUE, "node constant")
    placed = bytearray(body)
    for field, (part, kind, where) in zip(fields, plan, strict=True):
        require(part in field["symbol"] and field["kind"] in ((9, 41, 42) if kind == GOT else (kind,))
                and (kind == DATA or field["addend"] == -4), f"operand {field['symbol']}")
        if kind == GOT:
            address, held = where
            require((names if isinstance(held, str) else relative).get(address) == held, "GOT slot")
        elif isinstance(where, str):
            address = stubs[where]
        else:
            address = where
            require(kind == DATA or address in frames.at, "callee start")
        pos = field["offset"]
        require(body[pos:pos+4] == bytes(4), "object operand")
        struct.pack_into("<i", placed, pos, address + field["addend"] - start - pos)
    return bytes(placed)


# The shared check() and main() use these.
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY, base.COPIES = HERE, SOURCES, TARGETS, {}, COPIES
base.compile_sources, base.place = compile_sources, place
check = base.check

if __name__ == "__main__":
    base.main()

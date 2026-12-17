#!/usr/bin/env python3
"""Compare the order batch handler and the validator vote handler of node #115 with rebuilt Rust, for all three routers."""
import importlib.util
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("order_vote_base", ITEMS / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d, u, require = base.d, base.u, base.require
PLT, GOT = base.PLT, base.GOT
SOURCES = ("orders.rs", "vote.rs", "types.rs")


MALLOC, FREE = ("_rjem_malloc", GOT, (0x64df480, 0x6355830)), ("_rjem_sdallocx", GOT, (0x64df4a0, 0x635de30))
COPY, FAILED = ("memcpy", GOT, (0x64df508, "memcpy")), ("handle_error", GOT, (0x64df498, 0x141e264))


def orders(inner, checked):
    """The timed and recording copies also check both clone sizes for overflow."""
    if checked:
        return [FAILED, MALLOC, FAILED, MALLOC, COPY, ("5probe5inner", PLT, inner), FAILED, FREE, base.RESUME]
    return [MALLOC, MALLOC, COPY, ("5probe5inner", PLT, inner), FAILED, FAILED, FREE, base.RESUME]


def vote(finish):
    return [("memcmp", GOT, (0x64dfb50, "memcmp")), ("add", GOT, (0x64e6a30, 0x44d6400)),
            ("5probe6finish", PLT, finish)]


# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x2e41890: ("orders", "5probe6orders", orders(0x2c28f20, False)),
    0x59d68f0: ("orders", "5probe6orders", orders(0x5561980, True)),
    0x59d6660: ("orders", "5probe6orders", orders(0x55650b0, True)),
    0x285eb90: ("vote", "5probe4vote", vote(0x2c00e90)),
    0x58c32f0: ("vote", "5probe4vote", vote(0x54ee070)),
    0x58c2f60: ("vote", "5probe4vote", vote(0x54ee690)),
}
COPIES = {0x59d6660: "recording", 0x58c2f60: "recording"}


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
        for root in ("orders.rs", "vote.rs"):
            for copy in sorted(set(map(base.copy_of, TARGETS))):
                out = tmp / copy / root.removesuffix(".rs")
                out.mkdir(parents=True)
                for name in (root, "types.rs"):
                    (out / name).write_bytes((HERE / name).read_bytes())
                subprocess.run(["rustc", "+1.95.0", *base.FLAGS, "--cfg", copy, "-Awarnings", "-L",
                                f"dependency={deps}", "--extern", f"tikv_jemallocator={lib}", root], cwd=out, check=True)
                objects = [d.Object(p.read_bytes()) for p in sorted(out.glob("probe.*.rcgu.o"))
                           if p.read_bytes()[:4] == b"\x7fELF"]
                rows += [dict(row, copy=copy) for obj in objects for row in functions(obj, root)]
    return rows


def functions(obj, root):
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
                         cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex()))
    return rows


def place(frames, names, stubs, start, plan, row):
    body, fields = bytes.fromhex(row["body"]), row["relocations"]
    relative = frames.image.relative()
    require(len(fields) == len(plan), "operand count")
    placed = bytearray(body)
    for field, (part, kind, where) in zip(fields, plan, strict=True):
        require(part in field["symbol"] and field["kind"] in ((9, 41, 42) if kind == GOT else (kind,))
                and field["addend"] == -4, f"operand {field['symbol']}")
        if kind == GOT:
            address, held = where
            require((names if isinstance(held, str) else relative).get(address) == held, "GOT slot")
        elif isinstance(where, str):
            address = stubs[where]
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

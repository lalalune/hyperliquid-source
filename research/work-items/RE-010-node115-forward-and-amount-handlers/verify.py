#!/usr/bin/env python3
"""Compare the forwarding handler and the amount handler of node #115 with rebuilt Rust, for all three routers."""
import importlib.util
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("forward_amount_base", ITEMS / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d, u, require = base.d, base.u, base.require
PLT, GOT = base.PLT, base.GOT
SOURCES = ("forward.rs", "amount.rs", "types.rs")


# With --emit=obj rustc leaves std out of ThinLTO. The node has `String::clone` inlined in the forwarding
# handler, so both roots go through the link step. `true` stands in for the linker; nothing is linked.
FLAGS = [f for f in base.FLAGS if f != "--emit=obj"] + ["--emit=link", "-Clinker=true"]

MALLOC, FREE = ("_rjem_malloc", GOT, (0x64df480, 0x6355830)), ("_rjem_sdallocx", GOT, (0x64df4a0, 0x635de30))
COPY, FAILED = ("memcpy", GOT, (0x64df508, "memcpy")), ("handle_error", GOT, (0x64df498, 0x141e264))


def forward(inner):
    return [MALLOC, COPY, MALLOC, COPY, ("5probe5inner", PLT, inner), FAILED, FAILED, FREE, base.RESUME]


def amount(inner):
    return [("resolve", GOT, (0x64e5b38, 0x46aac00)), ("parse", GOT, (0x64e4e60, 0x43099f0)),
            ("to_f64", GOT, (0x64e4e68, 0x5c44b40)), ("drop_in_place", PLT, 0x42320d0), ("5probe5inner", PLT, inner)]


# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x29414e0: ("forward", "5probe7forward", forward(0x2c2e230)),
    0x54363a0: ("forward", "5probe7forward", forward(0x556caa0)),
    0x5436600: ("forward", "5probe7forward", forward(0x556d0b0)),
    0x285e890: ("set_amount", "5probe10set_amount", amount(0x2c2f930)),
    0x51533e0: ("set_amount", "5probe10set_amount", amount(0x556fdf0)),
    0x5153140: ("set_amount", "5probe10set_amount", amount(0x556f580)),
}
COPIES = {0x5436600: "recording", 0x5153140: "recording"}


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
        for root in ("forward.rs", "amount.rs"):
            for copy in sorted(set(map(base.copy_of, TARGETS))):
                out = tmp / copy / root.removesuffix(".rs")
                out.mkdir(parents=True)
                for name in (root, "types.rs"):
                    (out / name).write_bytes((HERE / name).read_bytes())
                subprocess.run(["rustc", "+1.95.0", *FLAGS, "--cfg", copy, "-Awarnings", "-L",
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
base.FLAGS, base.compile_sources, base.place = FLAGS, compile_sources, place
check = base.check

if __name__ == "__main__":
    base.main()

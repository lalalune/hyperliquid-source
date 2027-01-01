#!/usr/bin/env python3
"""Compare the batch handler, its std iterator bodies and the linked-user handler of node #115 with rebuilt Rust."""
import importlib.util
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("batch_link_base", ITEMS / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d, u, require = base.d, base.u, base.require
DATA, PLT, GOT = base.DATA, base.PLT, base.GOT
SOURCES = ("batch.rs", "linked.rs", "types.rs")
MALLOC, FREE = ("_rjem_malloc", GOT, (0x64df480, 0x6355830)), ("_rjem_sdallocx", GOT, (0x64df4a0, 0x635de30))
FAILED = ("handle_error", GOT, (0x64df498, 0x141e264))
TEXT = b"Trading user is not linked to this user."


def batch(inner, checked):
    """The timed and recording copies also check the clone's size for overflow."""
    return [FAILED] * checked + [MALLOC, FREE, ("from_iter", PLT, inner), FAILED]


def from_iter(fold, drop):
    return [FAILED, MALLOC, ("4fold", PLT, fold), ("drop_in_place", PLT, drop), base.CLEANUP, base.RESUME, FREE,
            base.RESUME]


def fold(row):
    return [("5probe3row", PLT, row), FREE, FREE, base.RESUME]


LINKED = [("search_tree", PLT, 0x35bdc20), ("binary_search_by", PLT, 0x4559130), MALLOC,
          ("anon.", DATA, (0x937c0d, 16)), ("anon.", DATA, (0x937c0d, 0)), ("5probe4mark", PLT, 0x51d3200), FAILED]

# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x2cf02c0: ("batch", "5probe5batch", batch(0x231cae0, False)),
    0x5132c60: ("batch", "5probe5batch", batch(0x5b30980, True)),
    0x5132ab0: ("batch", "5probe5batch", batch(0x5b2fbd0, True)),
    0x5b30980: ("batch_from_iter", "9from_iter", from_iter(0x5865410, 0x5b0c670)),
    0x5b2fbd0: ("batch_from_iter", "9from_iter", from_iter(0x5862ce0, 0x5b0c670)),
    0x2702b60: ("batch_fold", r"Iterator\$GT\$4fold", fold(0x2c26ca0)),
    0x5865410: ("batch_fold", r"Iterator\$GT\$4fold", fold(0x555d440)),
    0x5862ce0: ("batch_fold", r"Iterator\$GT\$4fold", fold(0x555f0d0)),
    0x58c3680: ("linked", "5probe6linked", LINKED),
    0x58c3830: ("linked", "5probe6linked", LINKED),
}
COPIES = {a: "recording" for a in (0x5132ab0, 0x5b2fbd0, 0x5862ce0, 0x58c3830)}
# Standard-library generics, instantiated for the row type. Not first-party code.
DEPENDENCY = {"batch_from_iter": "rust-alloc", "batch_fold": "rust-alloc"}


def compile_sources():
    work = d.ROOT / "work"
    work.mkdir(exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        tmp = Path(tmp)
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked", "--release", "--offline", "-p", "probe"],
                       cwd=base.HARNESS, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "deps")))
        deps = tmp / "deps/release/deps"
        lib, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
        for root in ("batch.rs", "linked.rs"):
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
                         constants=[constant(objects, s) for _, k, s, _ in found if k == DATA],
                         cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex()))
    return rows


def constant(objects, label):
    """Read a text constant. LLVM may keep it in the object of another codegen unit."""
    names = [label] if label.startswith(".") else [".rodata." + label]
    found, = {bytes(o.data[n]) for o in objects for n in names if n in o.data}
    return found.hex()


def place(frames, names, stubs, start, plan, row):
    body, fields = bytes.fromhex(row["body"]), row["relocations"]
    relative = frames.image.relative()
    require(len(fields) == len(plan), "operand count")
    texts = iter(row["constants"])
    placed = bytearray(body)
    for field, (part, kind, where) in zip(fields, plan, strict=True):
        skip = where[1] if kind == DATA else 0
        require(part in field["symbol"] and field["kind"] in ((9, 41, 42) if kind == GOT else (kind,))
                and field["addend"] == skip - 4, f"operand {field['symbol']}")
        if kind == GOT:
            address, held = where
            require((names if isinstance(held, str) else relative).get(address) == held, "GOT slot")
        elif kind == DATA:
            address = where[0] + skip
            # The handler loads 32 bytes of the text. The last eight are an immediate in its body.
            require(bytes.fromhex(next(texts)) == TEXT and frames.read(where[0], 32) == TEXT[:32], "text constant")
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
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY, base.COPIES = HERE, SOURCES, TARGETS, DEPENDENCY, COPIES
base.compile_sources, base.place = compile_sources, place
check = base.check

if __name__ == "__main__":
    base.main()

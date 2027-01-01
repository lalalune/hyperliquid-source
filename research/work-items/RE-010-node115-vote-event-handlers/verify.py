#!/usr/bin/env python3
"""Compare the vote handler, the event log function and the event's drop code of node #115 with rebuilt Rust."""
import importlib.util
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SPEC = importlib.util.spec_from_file_location("vote_event_base", ITEMS / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d, u, require = base.d, base.u, base.require
PLT, GOT, DATA = base.PLT, base.GOT, base.DATA
SOURCES = ("vote.rs", "events.rs")
# `link` instead of `obj` lets ThinLTO see the body of `events::record`. The linker itself is not run.
FLAGS = ["--emit=link" if f == "--emit=obj" else f for f in base.FLAGS] + ["-Clinker=true"]

MALLOC, FREE = ("_rjem_malloc", GOT, (0x64df480, 0x6355830)), ("_rjem_sdallocx", GOT, (0x64df4a0, 0x635de30))
MEMCPY = ("memcpy", GOT, (0x64df508, "memcpy"))
ERROR_DROP, ERROR_DEBUG = 0x44e0810, 0x46ef6d0
MILLION = ("", DATA, ("bytes", 0x4599a0, struct.pack("<d", 1e6)))
UNWRAP = b"called `Result::unwrap()` on an `Err` value"


def apply(event_drop):
    return [("add", GOT, (0x64e7a68, 0x44d7b10)), MILLION, ("drop_in_place", PLT, ERROR_DROP),
            ("", DATA, ("bytes", 0x451210, struct.pack("<4I", 0x43300000, 0x45300000, 0, 0))),
            ("", DATA, ("bytes", 0x450170, struct.pack("<2d", 2.0**52, 2.0**84))), MILLION,
            MALLOC, MEMCPY, ("6events6record", GOT, (0x64e6ad0, 0x3fbb2a0)),
            ("handle_alloc_error", GOT, (0x64df490, 0x141e251)), ("", DATA, ("bytes", 0x7d3212, UNWRAP)),
            ("", DATA, ("vtable", 0x648c5f8)), ("", DATA, ("location", 0x648b990)),
            ("unwrap_failed", GOT, (0x64df6a0, 0x1680c30)), ("drop_in_place", PLT, ERROR_DROP), base.RESUME, base.CLEANUP,
            ("drop_in_place", PLT, event_drop), base.RESUME]


def drop(table, frees):
    return [("", DATA, ("table", table))] + [FREE] * frees


EVENT_DROP = r"drop_in_place\$LT\$events\.\.Event\$GT\$"
# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x2c02dd0: ("apply", "5probe5apply", apply(0x2c97170)),
    0x54f2b10: ("apply", "5probe5apply", apply(0x5631820)),
    0x3fbb2a0: ("record", "6events6record", drop(0x7bf998, 7)),
    0x2c97170: ("event_drop", EVENT_DROP, drop(0x60b434, 8)),
    0x5631820: ("event_drop", EVENT_DROP, drop(0x9282d0, 8)),
    0x44e1250: ("event_drop", EVENT_DROP, drop(0x7d0004, 8)),
    0x51c1890: ("event_drop", EVENT_DROP, drop(0x91d8dc, 8)),
    0x5b1c630: ("event_drop", EVENT_DROP, drop(0x93d6c0, 8)),
}
# The same drop code exists in five places. One build may not stand for two addresses, so each has its own.
COPIES = {0x3fbb2a0: "log", 0x44e1250: "second", 0x51c1890: "third", 0x5b1c630: "fourth"}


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
        for copy in sorted(set(map(base.copy_of, TARGETS))):
            out = tmp / copy
            out.mkdir()
            for name in SOURCES:
                (out / name).write_bytes((HERE / name).read_bytes())
            subprocess.run(["rustc", "+1.95.0", "--crate-type", "rlib", "--edition", "2021", "--crate-name", "events",
                            "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "events.rs"], cwd=out, check=True)
            subprocess.run(["rustc", "+1.95.0", *FLAGS, "--cfg", copy, "-Awarnings", "-L", f"dependency={deps}",
                            "--extern", f"tikv_jemallocator={lib}", "--extern", "events=libevents.rlib", "vote.rs"],
                           cwd=out, check=True)
            for path in sorted(out.glob("*.rcgu.o")):
                blob = path.read_bytes()
                if blob[:4] == b"\x7fELF":
                    rows += [dict(row, copy=copy) for row in functions(Object(blob))]
    return rows


class Object(d.Object):
    """Accept symbols inside a section, as LLVM uses for constant pools."""
    def relocations(self, section):
        for at, kind, symbol, _, value, addend in relocations(self, section):
            yield at, kind, symbol, value + addend


def relocations(obj, section):
    """Like `Object.relocations`, but with the symbol's section and offset."""
    for at, info, addend in struct.iter_unpack("<QQq", obj.data[".rela" + section]):
        symbol, index, value, _ = obj.symbols[info >> 32]
        yield at, info & 0xffffffff, symbol, index, value, addend


def functions(obj):
    patterns = {pattern for _, pattern, _ in TARGETS.values()}
    rows = []
    for symbol, index, value, size in obj.functions:
        if value or not any(re.search(p + "17h", symbol) for p in patterns):
            continue
        section = obj.sections[index]["name"]
        (_, body, _, cie, cfi, lsda), = [r for r in u.object_frames(obj, {size}) if r[0] == symbol]
        fields, data = [], {}
        for pos, kind, label, where, offset, addend in relocations(obj, section):
            fields.append(dict(offset=pos, width=4, kind=kind, symbol=re.sub(r"\.llvm\.\d+$", "", label), addend=addend))
            if kind == DATA:
                data[str(pos)] = constant(obj, section, obj.sections[where]["name"], offset + addend + 4)
        rows.append(dict(source="events.rs" if "6events6record" in symbol or "events..Event" in symbol else "vote.rs",
                         symbol=symbol.split(".llvm.")[0], body=body.hex(), relocations=fields, data=data,
                         cie=cie.hex(), cfi=cfi.hex(), lsda=lsda and lsda.hex()))
    return rows


def constant(obj, text, section, start):
    """Read what an operand points to: the bytes, the pointers in them, or the cases of a jump table."""
    held = obj.data[section]
    if ".rela" + section not in obj.data:
        return dict(bytes=held[start:start+64].hex())
    cells = [(at, kind, obj.sections[index]["name"] == text, symbol, value + addend)
             for at, kind, symbol, index, value, addend in relocations(obj, section)]
    if all(kind == 2 and own for _, kind, own, _, _ in cells):
        require(start == 0 and not any(held) and [c[0] for c in cells] == list(range(0, len(held), 4)), "table cells")
        return dict(table=[to - at for at, _, _, _, to in cells])
    require(start == 0 and all(kind == 1 and to == 0 for _, kind, _, _, to in cells if kind == 1), "pointer cells")
    return dict(bytes=held.hex(), pointers=[[at, symbol] for at, _, _, symbol, _ in cells])


def place(frames, names, stubs, start, plan, row):
    body, fields = bytes.fromhex(row["body"]), row["relocations"]
    relative = frames.image.relative()
    require(len(fields) == len(plan), "operand count")
    placed = bytearray(body)
    for field, (part, kind, where) in zip(fields, plan, strict=True):
        require(part in field["symbol"] and field["kind"] in ((9, 41, 42) if kind == GOT else (kind,)),
                f"operand {field['symbol']}")
        pos = field["offset"]
        if kind == GOT:
            address, held = where
            require((names if isinstance(held, str) else relative).get(address) == held, "GOT slot")
        elif kind == DATA:
            address = where[1]
            same_data(frames, relative, start, where, row["data"][str(pos)])
        elif isinstance(where, str):
            address = stubs[where]
        else:
            address = where
            require(address in frames.at, "callee start")
        require(kind == DATA or field["addend"] == -4, "addend")
        require(body[pos:pos+4] == bytes(4), "object operand")
        struct.pack_into("<i", placed, pos, address - 4 - start - pos)
    return bytes(placed)


def same_data(frames, relative, start, where, built):
    kind, address = where[:2]
    if kind == "bytes":
        value = where[2]
        require(bytes.fromhex(built["bytes"])[:len(value)] == value == frames.read(address, len(value)), "constant")
    elif kind == "table":
        cases = built["table"]
        native = struct.unpack(f"<{len(cases)}i", frames.read(address, 4 * len(cases)))
        require([address + x - start for x in native] == cases, "jump table")
    elif kind == "vtable":
        # Drop code, size, alignment, `Debug::fmt`.
        words = struct.unpack("<4Q", bytes.fromhex(built["bytes"]))
        require(words == struct.unpack("<4Q", frames.read(address, 32)) == (0, 112, 16, 0), "vtable words")
        (_, first), (_, last) = built["pointers"]
        require([at for at, _ in built["pointers"]] == [0, 24] and "drop_in_place" in first and "fmt" in last, "vtable")
        require((relative.get(address), relative.get(address + 24)) == (ERROR_DROP, ERROR_DEBUG), "node vtable")
        require(ERROR_DROP in frames.at and ERROR_DEBUG in frames.at, "vtable targets")
    else:
        # The panic location. Its path, line and column are the original source's and cannot agree.
        require(kind == "location" and len(built["bytes"]) == 48 and address in relative, "location")


# The shared check() and main() use these.
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY, base.COPIES = HERE, SOURCES, TARGETS, {}, COPIES
base.FLAGS, base.compile_sources, base.place = FLAGS, compile_sources, place
check = base.check

if __name__ == "__main__":
    base.main()

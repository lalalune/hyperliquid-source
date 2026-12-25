#!/usr/bin/env python3
"""Rebuild distribute.rs and compare the complete #115 reward distribution.

Uses the verifier of RE-008-node115-staking-lock-and-debit-identity, with the object reader of
RE-008-node115-staking-address-set-writers. The source is compiled as a library crate under a small
final crate: rustc exports `RawVec::grow_one` from a library, and the node calls it through a slot.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


v = load("staking_lock_and_debit", "RE-008-node115-staking-lock-and-debit-identity")
Object = load("staking_address_set_writers", "RE-008-node115-staking-address-set-writers").Object
base, require = v.base, v.require
PC32, PLT32, GOTPCREL = v.PC32, v.PLT32, v.GOTPCREL
SOURCE, NAME, START, END = "distribute.rs", "distribute_staged_rewards", 0x422ABF0, 0x422C320
SYMBOL = "11BucketGuard3run"
COMMON = ["--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "-Cllvm-args=-threads=1"]
LIBRARY = ["--crate-type=rlib", "--crate-name=p", "-Ccodegen-units=16"]
FINAL = ["--crate-type=cdylib", "--crate-name=fin", "-Clto=thin", "-Csave-temps", "-Clinker=true"]
# RELATIVE slots: slot -> function or object.
SLOTS = {0x64E4EA8: 0x4524E40, 0x64EA6B8: 0x43BBE90, 0x64E0168: 0x64EFC58, 0x64DF498: 0x141E264,
         0x64DF480: 0x6355830, 0x64E1010: 0x1547530, 0x64DF9F0: 0x5C87D50, 0x64E01F8: 0x5BB59D0,
         0x64E0F38: 0x5BB5650, 0x64DF4C0: 0x1680CAB}
# Code line records: address -> file and line.
LINES = {0x6487478: (b"l1/src/qtys/impl_wei.rs", 6), 0x6487460: (b"l1/src/qtys/mod.rs", 835)}
# Loads of the state word, at offset 0x18 of the forced static.
ADDENDS = {0x93: 20, 0x1182: 20, 0x15EF: 20, 0x1630: 20}
PLAN = [
    (0x3e, PLT32, "3now", 0x5c842e0, "clock"),
    (0x68, PLT32, "3row", 0x3be6f50, "newest history row at or before the lagged round"),
    (0x93, PC32, "5TRACE", 0x64f01d8, "state of the forced static"),
    (0xa5, PLT32, "3now", 0x5c842e0, "clock"),
    (0x1cc, GOTPCREL, "_rjem_sdallocx", 0x64df4a0, "release the old staged ring"),
    (0x30e, PLT32, "dying_next", 0x3905690, "drain a staged tree"),
    (0x3f8, GOTPCREL, "memcmp", 0x64dfb50, "tree search"),
    (0x479, PLT32, "binary_search_by", 0x4554cb0, "ring search, profiles"),
    (0x4c1, PC32, ".LCPI", 0x451210, "integer to double, exponents"),
    (0x4cc, PC32, ".LCPI", 0x450170, "integer to double, offsets"),
    (0x4e4, PC32, ".LCPI", 0x459b50, "0.0001"),
    (0x4ec, PC32, ".LCPI", 0x4590b8, "1.01"),
    (0x531, PC32, ".LCPI", 0x459010, "infinity"),
    (0x53b, PC32, ".LCPI", 0x459090, "2^64"),
    (0x545, PC32, ".LCPI", 0x459090, "2^64"),
    (0x563, PC32, ".LCPI", 0x459360, "2^63"),
    (0x588, PC32, ".LCPI", 0x458d58, "largest double below 2^64"),
    (0x5ca, PLT32, "5entry", 0x3cd7640, "balance entry"),
    (0x5d4, PLT32, "or_default", 0x3f166d0, "value of the entry, zero if new"),
    (0x5e8, PC32, "anon.", 0x6487478, "code line of the subtraction report"),
    (0x5ee, GOTPCREL, "report", 0x64e4ea8, "report an amount overflow or underflow"),
    (0x65a, GOTPCREL, "grow_one", 0x64ea6b8, "grow the reward rows"),
    (0x755, GOTPCREL, "memcmp", 0x64dfb50, "tree search"),
    (0x7d6, PLT32, "binary_search_by", 0x4554e80, "ring search, stakes"),
    (0x907, PLT32, "checked_sum", 0x434f290, "checked sum of the stakes"),
    (0x9fb, PC32, ".LCPI", 0x451210, "integer to double, exponents"),
    (0xa07, PC32, ".LCPI", 0x450170, "integer to double, offsets"),
    (0xb06, PLT32, "tree_step", 0x37c3960, "stake tree step"),
    (0xb3f, PC32, ".LCPI", 0x451210, "integer to double, exponents"),
    (0xb47, PC32, ".LCPI", 0x450170, "integer to double, offsets"),
    (0xb6e, PC32, ".LCPI", 0x4590b8, "1.01"),
    (0xb8e, PC32, ".LCPI", 0x459010, "infinity"),
    (0xb98, PC32, ".LCPI", 0x459090, "2^64"),
    (0xba2, PC32, ".LCPI", 0x459090, "2^64"),
    (0xbcc, PC32, ".LCPI", 0x459360, "2^63"),
    (0xbf0, PC32, ".LCPI", 0x458d58, "largest double below 2^64"),
    (0xc3a, PLT32, "5entry", 0x3cd7640, "balance entry"),
    (0xc47, PLT32, "or_default", 0x3f166d0, "value of the entry, zero if new"),
    (0xc5d, PC32, "anon.", 0x6487478, "code line of the subtraction report"),
    (0xc63, GOTPCREL, "report", 0x64e4ea8, "report an amount overflow or underflow"),
    (0xcf8, GOTPCREL, "memcmp", 0x64dfb50, "tree search"),
    (0xd79, PLT32, "binary_search_by", 0x4556850, "ring search, balances"),
    (0xe74, GOTPCREL, "grow_one", 0x64ea6b8, "grow the reward rows"),
    (0xebe, PLT32, "5entry", 0x3cd7640, "balance entry"),
    (0xecb, PLT32, "or_default", 0x3f166d0, "value of the entry, zero if new"),
    (0xef2, PC32, "anon.", 0x6487478, "code line of the subtraction report"),
    (0xef8, GOTPCREL, "report", 0x64e4ea8, "report an amount overflow or underflow"),
    (0xf2f, PC32, "anon.", 0x6487460, "code line of the addition report"),
    (0xf35, GOTPCREL, "report", 0x64e4ea8, "report an amount overflow or underflow"),
    (0xf5d, PC32, "anon.", 0x6487460, "code line of the addition report"),
    (0xf63, GOTPCREL, "report", 0x64e4ea8, "report an amount overflow or underflow"),
    (0xf82, PC32, "anon.", 0x6487460, "code line of the addition report"),
    (0xf88, GOTPCREL, "report", 0x64e4ea8, "report an amount overflow or underflow"),
    (0xff9, PC32, "anon.", 0x6487460, "code line of the addition report"),
    (0xfff, GOTPCREL, "report", 0x64e4ea8, "report an amount overflow or underflow"),
    (0x101b, PC32, "anon.", 0x6487460, "code line of the addition report"),
    (0x1021, GOTPCREL, "report", 0x64e4ea8, "report an amount overflow or underflow"),
    (0x106f, GOTPCREL, "_rjem_sdallocx", 0x64df4a0, "release the drained ring"),
    (0x1097, PLT32, "dying_next", 0x3905690, "drain a staged tree"),
    (0x10c6, PLT32, "drop_in_place", 0x42320d0, "drop the reserve error"),
    (0x1125, PLT32, "delegate_rewards", 0x3c37ae0, "delegate every reward row"),
    (0x112f, PLT32, "3now", 0x5c842e0, "clock"),
    (0x117c, PLT32, "sub_timespec", 0x5c84210, "elapsed time"),
    (0x1182, PC32, "5TRACE", 0x64f01d8, "state of the forced static"),
    (0x11d7, PLT32, "dying_next", 0x3905690, "drain a staged tree"),
    (0x121e, PLT32, "3now", 0x5c842e0, "clock"),
    (0x1268, PLT32, "sub_timespec", 0x5c84210, "elapsed time"),
    (0x1281, PC32, ".LCPI", 0x459010, "infinity"),
    (0x128a, GOTPCREL, "OBSERVERS", 0x64e0168, "the observer registry"),
    (0x12ae, PC32, ".LCPI", 0x451210, "integer to double, exponents"),
    (0x12b6, PC32, ".LCPI", 0x450170, "integer to double, offsets"),
    (0x12ca, PC32, ".LCPI", 0x458d50, "nanoseconds per second"),
    (0x12d6, PC32, ".LCPI", 0x459010, "infinity"),
    (0x12e5, GOTPCREL, "OBSERVERS", 0x64e0168, "the observer registry"),
    (0x131e, GOTPCREL, "handle_error", 0x64df498, "name allocation failure"),
    (0x133a, GOTPCREL, "_rjem_malloc", 0x64df480, "allocate the name"),
    (0x1355, GOTPCREL, "memcpy", 0x64df508, "copy the name"),
    (0x13c0, GOTPCREL, "memcmp", 0x64dfb50, "tree search"),
    (0x141c, GOTPCREL, "OBSERVERS", 0x64e0168, "the observer registry"),
    (0x1463, GOTPCREL, "_rjem_sdallocx", 0x64df4a0, "release the name"),
    (0x14d5, PLT32, "or_make", 0x3704070, "observer entry, made if new"),
    (0x14dc, PC32, "", 0x64840b8, "code line of the record call"),
    (0x14f0, GOTPCREL, "record_at", 0x64e1010, "record the elapsed time"),
    (0x155d, GOTPCREL, "OBSERVERS", 0x64e0168, "the observer registry"),
    (0x1585, PC32, "", 0x6484010, "registry initializer vtable"),
    (0x158c, PC32, "", 0x6484038, "registry initializer location"),
    (0x159c, GOTPCREL, "4Once4call", 0x64df9f0, "run a lazy initializer"),
    (0x15a8, GOTPCREL, "OBSERVERS", 0x64e0168, "the observer registry"),
    (0x15b3, GOTPCREL, "lock_slow", 0x64e01f8, "contended lock"),
    (0x15bf, GOTPCREL, "OBSERVERS", 0x64e0168, "the observer registry"),
    (0x15c7, GOTPCREL, "unlock_slow", 0x64e0f38, "contended unlock"),
    (0x15d3, PC32, "5TRACE", 0x64f01c0, "the forced static"),
    (0x15ef, PC32, "5TRACE", 0x64f01d8, "state of the forced static"),
    (0x15f6, PC32, "", 0x63fe250, "static initializer vtable"),
    (0x15fd, PC32, "", 0x63fe278, "static initializer location"),
    (0x160d, GOTPCREL, "4Once4call", 0x64df9f0, "run a lazy initializer"),
    (0x1619, PC32, "5TRACE", 0x64f01c0, "the forced static"),
    (0x1630, PC32, "5TRACE", 0x64f01d8, "state of the forced static"),
    (0x1637, PC32, "", 0x63fe250, "static initializer vtable"),
    (0x163e, PC32, "", 0x63fe278, "static initializer location"),
    (0x1651, GOTPCREL, "4Once4call", 0x64df9f0, "run a lazy initializer"),
    (0x166f, PLT32, "drop_in_place", 0x4231990, "drop the totals, unwinding"),
    (0x16b0, PLT32, "_Unwind_Resume", 0x63f0a50, "resume unwinding"),
    (0x16c2, PLT32, "drop_in_place", 0x4231230, "drop the staged rows, unwinding"),
    (0x16e3, GOTPCREL, "_rjem_sdallocx", 0x64df4a0, "release the reward rows, unwinding"),
    (0x16eb, PLT32, "_Unwind_Resume", 0x63f0a50, "resume unwinding"),
    (0x16f1, GOTPCREL, "panic_in_cleanup", 0x64df4c0, "panic during cleanup"),
    (0x170d, PLT32, "drop_in_place", 0x4231dd0, "drop the result, unwinding"),
    (0x1715, PLT32, "_Unwind_Resume", 0x63f0a50, "resume unwinding"),
    (0x171c, GOTPCREL, "OBSERVERS", 0x64e0168, "the observer registry"),
    (0x1724, GOTPCREL, "unlock_slow", 0x64e0f38, "contended unlock"),
    (0x172c, GOTPCREL, "panic_in_cleanup", 0x64df4c0, "panic during cleanup"),]

v.HERE = HERE
v.UNITS = {SOURCE: 16}
v.FLAGS = COMMON + LIBRARY + ["|"] + COMMON + FINAL
v.OPCODES = {
    PC32: [b"\x8b\x05", b"\x48\x8d\x35", b"\x48\x8d\x3d", b"\x48\x8d\x05", b"\x48\x8d\x0d", b"\x48\x8d\x15",
           b"\x4c\x8d\x05", b"\xf2\x0f\x10\x05", b"\xf2\x0f\x10\x0d", b"\xf2\x0f\x10\x15", b"\xf3\x0f\x7e\x0d",
           b"\x66\x0f\x28\x15", b"\x66\x0f\x28\x1d", b"\xf2\x0f\x59\x05", b"\x66\x0f\x2e\x05", b"\xf2\x0f\x5c\x0d",
           b"\x0f\x14\x0d", b"\x66\x0f\x5c\x0d", b"\xf2\x0f\x5e\x05"],
    PLT32: [b"\xe8"],
    GOTPCREL: [b"\xff\x15", b"\x4c\x8b\x25", b"\x48\x8b\x0d", b"\x48\x8b\x3d"]}
v.FUNCTIONS = {NAME: (SOURCE, SYMBOL, START, END, PLAN)}
v.CALLEES = {(NAME, at): size for at, size in [
    (0x3E, 201), (0x479, 455), (0x5CA, 1119), (0x7D6, 459), (0xD79, 509), (0x117C, 198), (0x16C2, 90)]}
v.SOURCE_CONTROLS = [(NAME, a, b) for a, b in [
    ("Wei(payout.0 / 2)", "Wei(payout.0 / 4)"),
    ("if epoch == self.epoch {", "if epoch != self.epoch {"),
    ("ReserveOverflow = 0xc3", "ReserveOverflow = 0xc4"),
    (".is_some_and(|until| *now < until)", ".is_some_and(|until| *now <= until)"),
    ("break 'pay;\n                        }\n                        let pool = left;",
     "left = Wei(0);\n                            break 'pay;\n                        }\n                        let pool = left;"),
    ("        pub fn get(&self", "        #[inline]\n        pub fn get(&self"),
    ("c: [u64; 4],\n        stakes", "c: [u64; 5],\n        stakes"),
]]


def objects(source):
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "p.rs").write_text(source)
        (folder / "fin.rs").write_text("pub extern crate p;\n")
        for args in (LIBRARY + ["p.rs", "-o", "libp.rlib"],
                     FINAL + ["--extern", "p=libp.rlib", "fin.rs", "-o", "lib.so"]):
            subprocess.run(["rustc", "+1.95.0", *COMMON, *args], cwd=folder, check=True,
                           capture_output=True, text=True)
        return [Object(p.read_bytes()) for p in sorted(folder.glob("*.rcgu.o"))]


def constants(group, home, relocations):
    """Float constants and code lines must hold the node's values, not only sit at its addresses."""
    node, places = base.Node(), {at: address for at, _, _, address, _ in PLAN}
    count = 0
    for at, _, _, symbol in relocations:
        if not symbol.startswith((".LCPI", "anon.")):
            continue
        # Constant labels repeat between objects; code lines are unique in the build.
        o, section, value = next((x, s[2], s[3]) for x in ([home] if symbol.startswith(".LCPI") else group)
                                 for s in x.symbols if s[0] == symbol and s[2])
        data = o.body(o.heads[section])[value:]
        if symbol.startswith("anon."):
            require(struct.unpack_from("<QI", data, 8) == struct.unpack("<QI", node.read(places[at] + 8, 12)),
                    f"code line {at:#x}")
        else:
            size = 16 if o.names[section].endswith("cst16") else 8
            require(data[:size] == node.read(places[at], size), f"constant {at:#x}")
        count += 1
    require(count == sum(f in (".LCPI", "anon.") for _, _, f, _, _ in PLAN), "constant count")


def built(name):
    """The function, its frame and the bodies it calls."""
    committed = isinstance(name, str)
    group = objects((HERE / name).read_text() if committed else name[1])
    hits = [(o, s[0]) for o in group for s in o.symbols if s[1] == 2 and s[2] and SYMBOL in s[0]]
    require(len(hits) == 1, "one definition")
    o, symbol = hits[0]
    code, relocations = o.function(symbol)
    if committed:
        constants(group, o, relocations)
    callees = {}
    for at, _, _, callee in relocations:
        if committed and (NAME, at) in v.CALLEES:
            callees[at] = o.function(callee) or next(h for h in (x.function(callee) for x in group) if h)
    return {NAME: (code, relocations, v.frame(o, symbol), callees)}


def build_all():
    with ThreadPoolExecutor(2) as pool:
        first, second = pool.map(built, [SOURCE, SOURCE])
    require(first == second, "two builds differ")
    return first


def bindings(name, target, relocations):
    require(len(relocations) == len(PLAN), f"{name} relocation count")
    cells = set()
    for (at, kind, addend, symbol), (offset, want, fragment, address, _) in zip(relocations, PLAN):
        require((at, kind) == (offset, want) and fragment in symbol, f"{name} relocation {at:#x}")
        require(addend == ADDENDS.get(at, -4), f"{name} addend {at:#x}")
        require(any(target[at - len(x):at] == x for x in v.OPCODES[kind]), f"{name} opcode {at:#x}")
        require(START + at + 4 + struct.unpack_from("<i", target, at)[0] == address, f"{name} destination {at:#x}")
        if fragment == "5TRACE":
            cells.add(symbol)
    require(len(cells) == 1, "one forced static")


def byte_controls(node, records, bodies):
    row, = records
    target = node.read(START, END - START)
    masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"] + 4)}
    changed = sorted(set(range(len(bodies))) - masked)
    for at in changed:
        bad = bytearray(bodies)
        bad[at] ^= 1
        require(not v.compare(bytes(bad), target, row["relocations"])["relocation_qualified"], "byte control")
    plan = [(at, kind, ADDENDS.get(at, -4), fragment) for at, kind, fragment, _, _ in PLAN]
    bindings(NAME, target, plan)
    for at, *_ in plan:
        bad = bytearray(target)
        bad[at] ^= 1
        require(base.rejected(lambda: bindings(NAME, bytes(bad), plan)), "destination control")
    return len(changed), len(plan)


def node_facts(node):
    for slot, address in SLOTS.items():
        require(node.relative(slot) == address, f"slot {slot:#x}")
    for address, (path, line) in LINES.items():
        size, number = struct.unpack("<QI", node.read(address + 8, 12))
        require(node.read(node.relative(address), size) == path and number == line, f"code line {address:#x}")


v.built, v.bindings, v.byte_controls = built, bindings, byte_controls
# v.main() builds twice and compares; one call here already does both, side by side.
_done = []


def _once():
    if not _done:
        _done.append(build_all())
    return _done[0]


v.build_all = _once

if __name__ == "__main__":
    node_facts(base.Node())
    v.main()

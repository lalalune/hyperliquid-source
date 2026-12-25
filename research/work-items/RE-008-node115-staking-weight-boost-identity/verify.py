#!/usr/bin/env python3
"""Rebuild weights.rs and compare the complete #115 validator-weight function.

Uses the verifier of RE-008-node115-staking-lock-and-debit-identity, with the object reader of
RE-008-node115-staking-address-set-writers. The source is compiled as a library crate under a small
final crate: rustc exports `driftsort_main` from a library, and the node calls it through a slot.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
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
SOURCE, NAME, START, END = "weights.rs", "validator_weights", 0x4224B30, 0x42258C8
COMMON = ["--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "-Cllvm-args=-threads=1"]
LIBRARY = ["--crate-type=rlib", "--crate-name=p", "-Ccodegen-units=4"]
FINAL = ["--crate-type=cdylib", "--crate-name=fin", "-Clto=thin", "-Csave-temps", "-Clinker=true"]
CELL, NEXT, ROWS_MUT, DROP = 0x64FDB90, 0x37C4430, 0x4505590, 0x4230BC0
ONCE_CALL, OTHER_SET, UNWRAP_FAILED, IN_CLEANUP = 0x64DF9F0, 0x64E5BE8, 0x64DF830, 0x64DF4C0
DRIFTSORT = 0x64E9100
# RELATIVE slots: slot -> function. The first one is this function's own slot.
SLOTS = {0x64E8D08: START, DRIFTSORT: 0x36EA3E0}
STATE = "rotected4LAST"

v.HERE = HERE
v.UNITS = {SOURCE: 4}
v.FLAGS = COMMON + LIBRARY + ["|"] + COMMON + FINAL
v.OPCODES = {PC32: [b"\x8b\x05", b"\x48\x8d\x1d", b"\x48\x8d\x05", b"\x48\x8d\x3d", b"\x48\x8d\x0d", b"\x4c\x8d\x05"],
             PLT32: [b"\xe8"], GOTPCREL: [b"\xff\x15"]}
PLAN = [
    (0x2E, PC32, STATE, CELL + 0x18, "state of the lazy set, first use"),
    (0x35, PC32, STATE, CELL, "the lazy set, first use"),
    (0x55, PC32, STATE, CELL + 0x18, "initialize the lazy set, first use"),
    (0x5C, PC32, "", 0x6493680, "initializer vtable"),
    (0x63, PC32, "", 0x64936A8, "initializer location"),
    (0x73, GOTPCREL, "4Once4call", ONCE_CALL, "initialize the lazy set"),
    (0x7F, GOTPCREL, "other_protected", OTHER_SET, "protected set of the other chains"),
    (0x16C, PLT32, "from_iter", 0x3D70A50, "collect address and stake rows"),
    (0x180, PC32, STATE, CELL + 0x18, "state of the lazy set, second use"),
    (0x18F, PC32, STATE, CELL, "the lazy set, second use"),
    (0x19B, GOTPCREL, "other_protected", OTHER_SET, "protected set of the other chains"),
    (0x24B, PLT32, "from_iter", 0x3BCC5B0, "filter, limit and collect the map"),
    (0x352, PLT32, "4next", ROWS_MUT, "mutable row step, raise zero stakes"),
    (0x3B3, GOTPCREL, "memcmp", v.MEMCMP, "protected set search"),
    (0x5A4, PLT32, "4next", NEXT, "tree step of the total"),
    (0x759, PLT32, "4next", ROWS_MUT, "mutable row step, scale"),
    (0x7F3, GOTPCREL, "memcmp", v.MEMCMP, "protected set search"),
    (0x97B, PLT32, "from_iter", 0x3BCB9A0, "collect the map keyed by signer"),
    (0xBE4, PLT32, "5entry", 0x3CCD670, "map entry of a protected address"),
    (0xBEC, PLT32, "or_default", 0x3F18BA0, "value of the entry, zero if new"),
    (0xC6E, PLT32, "insert_tail", 0x4362D10, "insertion sort step"),
    (0xC86, PLT32, "4next", ROWS_MUT, "mutable row step, zero total"),
    (0xCB0, PC32, STATE, CELL, "the lazy set, second use"),
    (0xCCF, PC32, STATE, CELL + 0x18, "initialize the lazy set, second use"),
    (0xCD6, PC32, "", 0x6493680, "initializer vtable"),
    (0xCDD, PC32, "", 0x64936A8, "initializer location"),
    (0xCED, GOTPCREL, "4Once4call", ONCE_CALL, "initialize the lazy set"),
    (0xCFC, PC32, "", 0x646EBD8, "location of the first unwrap"),
    (0xD02, GOTPCREL, "unwrap_failed", UNWRAP_FAILED, "unwrap of None"),
    (0xD0B, PC32, "", 0x646AA60, "location of the second unwrap"),
    (0xD11, GOTPCREL, "unwrap_failed", UNWRAP_FAILED, "unwrap of None"),
    (0xD24, GOTPCREL, "driftsort_main", DRIFTSORT, "sort more than 20 rows"),
    (0xD51, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release the rows, unwinding"),
    (0xD59, PLT32, "_Unwind_Resume", v.UNWIND, "resume unwinding"),
    (0xD6C, PLT32, "drop_in_place$LT$p..l1_map..L1Map", DROP, "drop the map, unwinding"),
    (0xD74, GOTPCREL, "panic_in_cleanup", IN_CLEANUP, "panic during cleanup"),
    (0xD84, PLT32, "drop_in_place$LT$p..l1_map..L1Map", DROP, "drop the map, unwinding"),
    (0xD8C, PLT32, "_Unwind_Resume", v.UNWIND, "resume unwinding"),
    (0xD92, GOTPCREL, "panic_in_cleanup", IN_CLEANUP, "panic during cleanup")]
ADDENDS = {at: 0x14 for at, _, _, to, _ in PLAN if to == CELL + 0x18}
v.FUNCTIONS = {NAME: (SOURCE, NAME, START, END, PLAN)}
v.CALLEES = {(NAME, 0x5A4): 532, (NAME, 0xD6C): 155, (NAME, 0xD84): 155}
v.SOURCE_CONTROLS = [(NAME, a, b) for a, b in [
    ("max = max.max(part);", "if part > max {\n                    max = part;\n                }"),
    ("self.rows_mut().map(|(k, v)| (k, v))", "self.rows_mut()"),
    ("    pub fn protected(", "    #[inline]\n    pub fn protected("),
    ("values.try_fold(0u64, |sum, n| sum.checked_add(*n))",
     "let mut sum = 0u64;\n        for n in values {\n            sum = sum.checked_add(*n)?;\n        }\n        Some(sum)"),
    ("if protected.is_empty() || protected.contains(a)", "if protected.contains(a)"),
    ("checked_mul(1000)", "checked_mul(100)"),
    ("count < 4", "count < 5"),
]]


def objects(_, source):
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "p.rs").write_text(source)
        (folder / "fin.rs").write_text("pub extern crate p;\n")
        for args in (LIBRARY + ["p.rs", "-o", "libp.rlib"],
                     FINAL + ["--extern", "p=libp.rlib", "fin.rs", "-o", "lib.so"]):
            subprocess.run(["rustc", "+1.95.0", *COMMON, *args], cwd=folder, check=True,
                           capture_output=True, text=True)
        return [Object(p.read_bytes()) for p in sorted(folder.glob("*.rcgu.o"))]


def built(name):
    """The function, its frame and the bodies it calls; a call inside the object stays inside it."""
    source = (HERE / name).read_text() if isinstance(name, str) else name[1]
    group = objects(SOURCE, source)
    o = next(o for o in group if any(s[0] == NAME and s[1] == 2 and s[2] for s in o.symbols))
    code, relocations = o.function(NAME)
    callees = {}
    for at, _, _, callee in relocations:
        if (NAME, at) in v.CALLEES:
            hit = o.function(callee) or next(h for h in (x.function(callee) for x in group) if h)
            callees[at] = hit
    return {NAME: (code, relocations, v.frame(o, NAME), callees)}


def bindings(name, target, relocations):
    require(len(relocations) == len(PLAN), f"{name} relocation count")
    cells = set()
    for (at, kind, addend, symbol), (offset, want, fragment, address, _) in zip(relocations, PLAN):
        require((at, kind) == (offset, want) and fragment in symbol, f"{name} relocation {at:#x}")
        require(addend == ADDENDS.get(at, -4), f"{name} addend {at:#x}")
        require(any(target[at - len(x):at] == x for x in v.OPCODES[kind]), f"{name} opcode {at:#x}")
        require(START + at + 4 + struct.unpack_from("<i", target, at)[0] == address, f"{name} destination {at:#x}")
        if fragment == STATE:
            cells.add(symbol)
    require(len(cells) == 1, "one lazy set")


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


v.built, v.bindings, v.byte_controls = built, bindings, byte_controls

if __name__ == "__main__":
    reader = base.Node()
    for slot, function in SLOTS.items():
        require(reader.relative(slot) == function, f"slot {slot:#x}")
    v.main()

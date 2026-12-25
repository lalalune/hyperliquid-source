#!/usr/bin/env python3
"""Rebuild jailing.rs and compare the complete #115 function that applies a jailing action.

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
SOURCE, NAME, START, END = "jailing.rs", "apply", 0x3C3C260, 0x3C3CFB1
COMMON = ["--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "-Cllvm-args=-threads=1"]
LIBRARY = ["--crate-type=rlib", "--crate-name=p", "-Ccodegen-units=6"]
FINAL = ["--crate-type=cdylib", "--crate-name=fin", "-Clto=thin", "-Csave-temps", "-Clinker=true"]
GATE = 0x64F01C0
# RELATIVE slots: slot -> function.
SLOTS = {0x64E8D08: 0x4224B30, 0x64E5BE8: 0x46F3FC0, 0x64DF9F0: 0x5C87D50, 0x64E7E88: 0x3D66200,
         0x64E9470: 0x37007B0, 0x64DF4C0: 0x1680CAB}
STATE = "4GATE"

v.HERE = HERE
v.UNITS = {SOURCE: 6}
v.FLAGS = COMMON + LIBRARY + ["|"] + COMMON + FINAL
v.OPCODES = {PC32: [b"\x8b\x05", b"\x48\x8d\x05", b"\x48\x8d\x3d", b"\x48\x8d\x0d", b"\x4c\x8d\x05", b"\xf3\x0f\x7e\x05"],
             PLT32: [b"\xe8"],
             GOTPCREL: [b"\xff\x15", b"\x4c\x8b\x25", b"\x4c\x8b\x35", b"\x4c\x8b\x2d"]}
PLAN = [
    (0x21, PC32, STATE, GATE + 0x18, "state of the lazy statistics"),
    (0x58, PLT32, "jail", 0x3C35A10, "jail the signer"),
    (0x194, PLT32, "4next", 0x37C8560, "step over the profiles"),
    (0x25B, GOTPCREL, "memcmp", v.MEMCMP, "search of the disabled set"),
    (0x2FE, PLT32, "7History3row", 0x3BE6F50, "current history row"),
    (0x327, GOTPCREL, "validator_weights", 0x64E8D08, "weights by signer"),
    (0x34D, GOTPCREL, "exempt_base", 0x64E5BE8, "protected set of the chain"),
    (0x373, PLT32, "binary_search_by", 0x455A9E0, "ring search"),
    (0x3C7, PLT32, "from_iter", 0x451D7F0, "collect the exempt set"),
    (0x400, GOTPCREL, "memcmp", v.MEMCMP, "exempt set search"),
    (0x508, PLT32, "7Tracker3add", 0x368FA30, "record the vote"),
    (0x527, PLT32, "parts..Votes", 0x3D05970, "drop the returned votes"),
    (0x536, PLT32, "parts..Votes", 0x3D05970, "drop the returned votes, other path"),
    (0x558, PC32, "", 0x6476890, "caller location"),
    (0x56D, PLT32, "take_votes", 0x3676A30, "take the votes"),
    (0x584, PLT32, "4drop", 0x392EA10, "drop the exempt set"),
    (0x5B2, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release the weight ring"),
    (0x631, PLT32, "from_iter", 0x3D6F520, "join votes and weights"),
    (0x6FD, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release the rows"),
    (0x71C, PLT32, "jail", 0x3C35A10, "jail the validator"),
    (0x729, PLT32, "4drop", 0x392EA10, "drop the weights tree"),
    (0x751, PLT32, "4drop", 0x392CC20, "drop a tree"),
    (0x76F, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release a ring"),
    (0x77B, PC32, STATE, GATE, "the lazy cell"),
    (0x797, PC32, STATE, GATE + 0x18, "initialize the lazy cell"),
    (0x79E, PC32, "", 0x63FE250, "initializer vtable"),
    (0x7A5, PC32, "", 0x63FE278, "initializer location"),
    (0x7BD, GOTPCREL, "4Once4call", 0x64DF9F0, "initialize the lazy cell"),
    (0x81A, GOTPCREL, "memcmp", v.MEMCMP, "jailed set search"),
    (0x8B2, PLT32, "binary_search_by", 0x455A9E0, "ring search"),
    (0x8F2, GOTPCREL, "memcmp", v.MEMCMP, "tree search"),
    (0x9A6, GOTPCREL, "exempt_base", 0x64E5BE8, "protected set of the chain"),
    (0xA0E, PLT32, "from_iter", 0x451D7F0, "collect the exempt set"),
    (0xAAB, PLT32, "4drop", 0x392EA10, "drop the exempt set"),
    (0xAC2, PLT32, "4drop", 0x392EA10, "drop the exempt set"),
    (0xAEE, PLT32, "BTreeMap", 0x39006D0, "jail end time, tree"),
    (0xB0B, PLT32, "binary_search_by", 0x4552BA0, "jail end time, ring"),
    (0xB8D, PLT32, "5entry", 0x3CD6600, "last unjail time"),
    (0xBBC, PLT32, "3get", 0x3F1A400, "stored time"),
    (0xBE9, PC32, "", 0x458F40, "300.0 seconds"),
    (0xBEF, GOTPCREL, "add_secs", 0x64E7E88, "add seconds"),
    (0xC39, PLT32, "6insert", 0x3F1A470, "replace the stored time"),
    (0xC78, PLT32, "insert_entry", 0x3F19E60, "insert the time"),
    (0xC80, PLT32, "into_mut", 0x3F1A610, "value of the new entry"),
    (0xC92, PLT32, "6remove", 0x39038F0, "remove the signer from jail"),
    (0xCC4, PLT32, "insertion_sort_shift_left", 0x4375F50, "insertion sort, up to 20 rows"),
    (0xCF4, GOTPCREL, "driftsort_main", 0x64E9470, "sort more than 20 rows"),
    (0xD19, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release the rows, unwinding"),
    (0xD2D, PLT32, "4drop", 0x392EA10, "drop a tree, unwinding"),
    (0xD3F, PLT32, "l1_map..L1Map", 0x3CF03E0, "drop the weights, unwinding"),
    (0xD47, PLT32, "_Unwind_Resume", v.UNWIND, "resume unwinding"),
    (0xD4D, GOTPCREL, "panic_in_cleanup", 0x64DF4C0, "panic during cleanup")]
ADDENDS = {at: 0x14 for at, _, _, to, _ in PLAN if to == GATE + 0x18}
v.FUNCTIONS = {NAME: (SOURCE, NAME, START, END, PLAN)}
v.CALLEES = {(NAME, at): size for at, size in {
    0x194: 540, 0x373: 455, 0x527: 378, 0x536: 378, 0x631: 1725, 0x8B2: 455, 0xAEE: 218,
    0xB0B: 459, 0xBBC: 102, 0xC39: 131, 0xC80: 102, 0xCC4: 483, 0xD3F: 39}.items()}
v.SOURCE_CONTROLS = [(NAME, a, b) for a, b in [
    ("if let Some(&until) = self.until.get(signer)\n                    && until > *now\n                {",
     "if self.until.get(signer).is_some_and(|t| *t > *now) {\n                    let until = *now;"),
    ("if sum.saturating_mul(2) >= total", "if sum.saturating_mul(2) > total"),
    ("e.get().after(300.0) > *now", "e.get().after(300.0) >= *now"),
    ("if self.disabled.contains_key(&validator) {\n                    return;\n                }\n", ""),
    ("rows.sort();", "rows.sort_by_key(|r| r.0);"),
    ("total = plus(total, r.1);", "total += r.1;"),
    ("JailedUntil(super::time::Moment) = 0xa0", "JailedUntil(super::time::Moment) = 0xa1"),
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
    require(len(cells) == 1, "one lazy cell")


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

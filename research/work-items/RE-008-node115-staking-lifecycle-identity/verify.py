#!/usr/bin/env python3
"""Rebuild lifecycle.rs and compare the complete #115 validator lifecycle function.

Uses the verifier of RE-008-node115-staking-lock-and-debit-identity, with the object reader of
RE-008-node115-staking-address-set-writers. The source is compiled as a library crate under a small
final crate: the calls into the map code and `VecDeque` then come out as in the node.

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
SOURCE, NAME, START, END = "lifecycle.rs", "lifecycle", 0x3C3D480, 0x3C3F412
COMMON = ["--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "-Cllvm-args=-threads=1"]
LIBRARY = ["--crate-type=rlib", "--crate-name=p", "-Ccodegen-units=16"]
FINAL = ["--crate-type=cdylib", "--crate-name=fin", "-Clto=thin", "-Csave-temps", "-Clinker=true"]
GATE = 0x64F01C0
# RELATIVE slots: slot -> function.
SLOTS = {0x64DF4A0: 0x635DE30, 0x64DF480: 0x6355830, 0x64E7F00: 0x3C377B0, 0x64E7E88: 0x3D66200,
         0x64DF9F0: 0x5C87D50, 0x64DF770: 0x1680BD0, 0x64DF498: 0x141E264}
STATE = "4GATE"

v.HERE = HERE
v.UNITS = {SOURCE: 16}
v.FLAGS = COMMON + LIBRARY + ["|"] + COMMON + FINAL
v.OPCODES = {PLT32: [b"\xe8"],
             PC32: [b"\x48\x8d\x05", b"\x48\x8d\x0d", b"\x48\x8d\x15", b"\x48\x8d\x3d", b"\x4c\x8d\x05", b"\x8b\x05"],
             GOTPCREL: [b"\x48\x8b\x2d", b"\x4c\x8b\x25", b"\x4c\x8b\x35", b"\x4c\x8b\x3d", b"\xff\x15"]}
PLAN = [
    (0x30, PC32, STATE, GATE + 0x18, "state of the lazy cell"),
    (0x188, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x1e3, GOTPCREL, "memcmp", v.MEMCMP, "tree search"),
    (0x305, GOTPCREL, "memcmp", v.MEMCMP, "tree search"),
    (0x3e0, PLT32, "5check", 0x3C3A700, "validate the profile"),
    (0x492, PLT32, "8activate", 0x4225B80, "activate the user"),
    (0x4f0, PLT32, "6insert", 0x3CDD700, "insert the profile"),
    (0x50f, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x526, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x60c, PLT32, "binary_search_by", 0x4554E80, "ring search, stake"),
    (0x6a8, GOTPCREL, "memcmp", v.MEMCMP, "tree search"),
    (0x74c, PLT32, "binary_search_by", 0x4554CB0, "ring search, profiles"),
    (0x8b0, PLT32, "binary_search_by", 0x4554CB0, "ring search, profiles"),
    (0xa79, PLT32, "UserError", 0x3D08DF0, "drop an error"),
    (0xacf, PLT32, "10remove_row", 0x3CE5780, "remove the user from the active map"),
    (0xb0c, GOTPCREL, "memcmp", v.MEMCMP, "tree search"),
    (0xbaf, PLT32, "binary_search_by", 0x4554CB0, "ring search, profiles"),
    (0xbde, PLT32, "UserError", 0x3D08DF0, "drop an error"),
    (0xc36, GOTPCREL, "_rjem_malloc", 0x64DF480, "copy a text"),
    (0xc53, GOTPCREL, "memcpy", 0x64DF508, "copy a text"),
    (0xca5, GOTPCREL, "_rjem_malloc", 0x64DF480, "copy a text"),
    (0xcc0, GOTPCREL, "memcpy", 0x64DF508, "copy a text"),
    (0xd16, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0xdae, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0xe0d, PLT32, "remove_kv", 0x3712D20, "remove the profile, tree"),
    (0xe3a, PLT32, "6remove", 0x4562050, "remove the profile, ring"),
    (0xea3, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x1074, PLT32, "from_iter", 0x3DB1470, "collect the profile rows for a ring"),
    (0x109b, PLT32, "4drop", 0x3934A00, "drop the profile tree"),
    (0x10f0, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x1103, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x1125, PLT32, "6remove", 0x3903310, "remove the times, tree"),
    (0x113b, PLT32, "binary_search_by", 0x4555050, "ring search, times"),
    (0x1158, PLT32, "6remove", 0x4562190, "remove the times, ring"),
    (0x1216, PLT32, "from_iter", 0x3DCF5A0, "collect the times rows for a ring"),
    (0x12b7, PLT32, "dying_next", 0x390C0C0, "step over the old times tree"),
    (0x12fc, PLT32, "6retire", 0x3C36BA0, "retire the signer"),
    (0x1405, PLT32, "5check", 0x3C3A700, "validate the profile"),
    (0x14db, GOTPCREL, "may_change", 0x64E7F00, "signer change allowed"),
    (0x153d, PLT32, "6insert", 0x3CDD700, "insert the profile"),
    (0x154e, PLT32, "staking..Profile", 0x3D11330, "drop a profile"),
    (0x1578, PLT32, "4jail", 0x3C35A10, "jail the signer"),
    (0x15ca, PLT32, "6retire", 0x3C36BA0, "retire the signer"),
    (0x16b6, PLT32, "7get_mut", 0x3CEAF10, "times of the user"),
    (0x16f3, GOTPCREL, "add_secs", 0x64E7E88, "add seconds"),
    (0x1766, GOTPCREL, "add_secs", 0x64E7E88, "add seconds"),
    (0x1811, PLT32, "from_iter", 0x3DCF5A0, "collect the times rows for a ring"),
    (0x18a7, PLT32, "dying_next", 0x390C0C0, "step over the old times tree"),
    (0x1900, PLT32, "binary_search_by", 0x4555050, "ring search, times"),
    (0x1960, PLT32, "from_iter", 0x387D5C0, "ring to tree, times"),
    (0x1978, PLT32, "4drop", 0x3933480, "drop the times tree"),
    (0x19da, PLT32, "insert_mut", 0x454A910, "insert the times, ring"),
    (0x19f8, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x1a4a, GOTPCREL, "memcmp", v.MEMCMP, "tree search"),
    (0x1b17, PLT32, "8l1_entry", 0x3F1A500, "replace the times"),
    (0x1b70, PLT32, "insert_entry", 0x3708660, "insert the times, tree"),
    (0x1bc7, PLT32, "4jail", 0x3C35A10, "jail the signer"),
    (0x1c15, PLT32, "staking..Profile", 0x3D11330, "drop a profile"),
    (0x1c44, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x1c62, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x1c92, PC32, STATE, GATE, "the lazy cell"),
    (0x1cae, PC32, STATE, GATE + 0x18, "state of the lazy cell"),
    (0x1cb5, PC32, "", 0x63FE250, "initializer vtable"),
    (0x1cbc, PC32, "", 0x63FE278, "initializer location"),
    (0x1ccc, GOTPCREL, "4Once4call", 0x64DF9F0, "initialize the lazy cell"),
    (0x1cdf, PC32, "", 0x7C624D, "message text"),
    (0x1ce6, PC32, "", 0x647DC88, "caller location"),
    (0x1cf1, GOTPCREL, "expect_failed", 0x64DF770, "map was not searched"),
    (0x1d01, GOTPCREL, "handle_error", 0x64DF498, "allocation failure"),
    (0x1d11, GOTPCREL, "handle_error", 0x64DF498, "allocation failure"),
    (0x1d7f, PLT32, "staking..Profile", 0x3D11330, "drop a profile"),
    (0x1dd2, PLT32, "staking..Profile", 0x3D11330, "drop a profile"),
    (0x1e00, PLT32, "staking..Profile", 0x3D11330, "drop a profile"),
    (0x1e46, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x1e72, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x1f4c, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x1f6b, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release memory"),
    (0x1f75, PLT32, "_Unwind_Resume", v.UNWIND, "resume unwinding"),
    (0x1f84, PLT32, "staking..Profile", 0x3D11330, "drop a profile"),
    (0x1f8e, PLT32, "_Unwind_Resume", v.UNWIND, "resume unwinding")]
ADDENDS = {at: 0x14 for at, _, _, to, _ in PLAN if to == GATE + 0x18}
v.FUNCTIONS = {NAME: (SOURCE, NAME, START, END, PLAN)}
v.CALLEES = {(NAME, at): size for at, size in {
    0x60c: 459, 0x74c: 455, 0xe0d: 342, 0xe3a: 308, 0x1074: 800, 0x109b: 233, 0x1125: 597, 0x113b: 509,
    0x1158: 218, 0x1216: 785, 0x154e: 48, 0x16b6: 296, 0x1960: 411, 0x1978: 139, 0x19da: 261, 0x1b17: 145,
    0x1b70: 333}.items()}
v.SOURCE_CONTROLS = [(NAME, a, b) for a, b in [
    ("if unknown_check(0) { return Err(UserError::Input); } ", ""),
    ("self.profiles.len() > 999", "self.profiles.len() > 1000"),
    ("if times.changed.after(self.local) > *now", "if times.changed.after(self.local) >= *now"),
    ("if ip.is_some() || signer.is_some() {", "if signer.is_some() {"),
    ("if ip.is_some() && !free", "if !free"),
    ("SignerRecent = 0x135", "SignerRecent = 0x138"),
    ("times.changed = *now;\n                        self.changed = *now;", "times.changed = *now;"),
]]


def objects(_, source):
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "p.rs").write_text(source, encoding="utf-8")
        (folder / "fin.rs").write_text("pub extern crate p;\n", encoding="utf-8")
        for args in (LIBRARY + ["p.rs", "-o", "libp.rlib"],
                     FINAL + ["--extern", "p=libp.rlib", "fin.rs", "-o", "lib.so"]):
            subprocess.run(["rustc", "+1.95.0", *COMMON, *args], cwd=folder, check=True,
                           capture_output=True, text=True)
        return [Object(p.read_bytes()) for p in sorted(folder.glob("*.rcgu.o"))]


def built(name):
    """The function, its frame and the bodies it calls; a call inside the object stays inside it."""
    source = (HERE / name).read_text(encoding="utf-8") if isinstance(name, str) else name[1]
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

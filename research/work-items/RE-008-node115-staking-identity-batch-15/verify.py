#!/usr/bin/env python3
"""Rebuild probe.rs and compare the #115 validator jailing function.

Uses the verifiers of batches 1 to 10, with the ThinLTO build of batch 6 and
the constant comparison of batch 10.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_10", HERE.parent / "RE-008-node115-staking-identity-batch-10/verify.py")
batch_10 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_10)
batch_4, base = batch_10.batch_4, batch_10.base
require = base.require

PC32, PLT32, GOTPCREL = batch_10.PC32, base.PLT32, base.GOTPCREL
# mov, lea
batch_4.OPCODES[PC32] = [b"\x8b\x05", b"\x48\x8d\x05", b"\x48\x8d\x1d", b"\x48\x8d\x3d", b"\x48\x8d\x0d",
    b"\x4c\x8d\x05"]
# call, mov
batch_4.OPCODES[GOTPCREL] = [b"\xff\x15", b"\x4c\x8b\x25"]
ONCE = (0x64936A8, 0x63FE278)
# Pointer slots and the functions they hold.
SLOTS = {0x64e5be8: 0x46f3fc0, 0x64df9f0: 0x5c87d50, 0x64e7f00: 0x3c377b0}
# Relocations into the middle of a lazy static, at its once state.
ADDENDS = {0x2a: 0x14, 0x7d: 0x14, 0x3dd: 0x14, 0x4a7: 0x14}

base.HERE = HERE
base.FUNCTIONS = {
    "jail_signer": (0x3c35a10, 0x3c35fdb, [
        (0x2A, PC32, "LOCAL", 0x64FDBA8, "protected set of chain 3, once state"),
        (0x35, PC32, "LOCAL", 0x64FDB90, "protected set of chain 3"),
        (0x49, GOTPCREL, "private_ip_users", 0x64E5BE8, "protected set of other chains, 0x46f3fc0 (contract)"),
        (0x64, PC32, "LOCAL", 0x64FDB90, "protected set of chain 3"),
        (0x7D, PC32, "LOCAL", 0x64FDBA8, "protected set of chain 3, once state"),
        (0x84, PC32, "anon.", 0x6493680, "protected set initializer vtable"),
        (0x8B, PC32, "anon.", 0x64936A8, "once.rs location"),
        (0x9E, GOTPCREL, "Once4call", 0x64DF9F0, "one-time init"),
        (0x12B, PLT32, "step", 0x37C5980, "set iterator step (contract)"),
        (0x163, PLT32, "drop_error", 0x3D08DF0, "drop the unused error (contract)"),
        (0x1BA, PLT32, "step", 0x37C5980, "set iterator step (contract)"),
        (0x245, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x2AD, PLT32, "drop_error", 0x3D08DF0, "drop the unused error (contract)"),
        (0x2DD, PLT32, "drop_error", 0x3D08DF0, "drop the unused error (contract)"),
        (0x2EA, PLT32, "step", 0x37C5980, "set iterator step (contract)"),
        (0x319, PLT32, "position", 0x4554CB0, "ring search, profiles (contract)"),
        (0x354, PLT32, "drop_error", 0x3D08DF0, "drop the unused error (contract)"),
        (0x3CF, GOTPCREL, "may_jail", 0x64E7F00, "protected validator check, 0x3c377b0 (contract)"),
        (0x3DD, PC32, "GATE", 0x64F01D8, "unread lazy static, once state"),
        (0x405, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x48E, PC32, "GATE", 0x64F01C0, "unread lazy static"),
        (0x4A7, PC32, "GATE", 0x64F01D8, "unread lazy static, once state"),
        (0x4AE, PC32, "anon.", 0x63FE250, "unread lazy static initializer vtable"),
        (0x4B5, PC32, "anon.", 0x63FE278, "once.rs location"),
        (0x4C8, GOTPCREL, "Once4call", 0x64DF9F0, "one-time init"),
        (0x540, PLT32, "put", 0x370BED0, "vacant insert, jailed set (contract)"),
        (0x577, PLT32, "until_entry", 0x3CD6600, "jailed-until entry (contract)"),
        (0x591, PLT32, "or_insert", 0x3F19D50, "jailed-until row (contract)")]),
}
batch_10.CONSTANTS.clear()
# Source edits that must stop the function from matching.
NAME = "jail_signer"
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("if chain == 3 {", "if chain == 2 {"),
    ("NoProfile = 0x95", "NoProfile = 0x96"),
    (".is_ok_and(|s| s == signer)", ".is_ok_and(|s| s != signer)"),
    ("if !may_jail(self, chain, user) {", "if may_jail(self, chain, user) {"),
    ("            warm();\n", ""),
    ("            self.jailed.insert(signer);\n", ""),
    ("if until > *row {", "if until < *row {"),
    ("if until > *row {", "if until >= *row {"),
    ("        c: [u64; 2],\n", "        c: [u64; 3],\n"),
    ("ok_or(UserError::NoProfile)", "ok_or_else(|| UserError::NoProfile)"),
    ("pub fn step<'a>", "#[inline(never)]\n    pub fn step<'a>"),
]]

_check_bindings, _evaluate = base.check_bindings, base.evaluate


def check_bindings(name, target, relocations):
    """As in batch 4. `evaluate` checks the addends."""
    _check_bindings(name, target, [(at, kind, -4, symbol) for at, kind, _, symbol in relocations])


def evaluate(node, found):
    for name, (_, relocations, _) in found.items():
        for at, _, addend, _ in relocations:
            require(addend == ADDENDS.get(at, -4), f"{name} addend {at:#x}")
    return _evaluate(node, found)


base.check_bindings, base.evaluate = check_bindings, evaluate


def check_data(node):
    """The panic locations and pointer slots named by the plan."""
    for at in ONCE:
        length = struct.unpack("<Q", node.read(at + 8, 8))[0]
        require(node.read(node.relative(at), length).endswith(b"/library/std/src/sync/once.rs"), f"location {at:#x}")
    for slot, target in SLOTS.items():
        require(node.relative(slot) == target, f"slot {slot:#x}")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()

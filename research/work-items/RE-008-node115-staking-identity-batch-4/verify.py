#!/usr/bin/env python3
"""Rebuild probe.rs and compare two complete #115 staking withdrawal functions.

Uses the verifiers of batches 1 to 3 with this packet's functions and controls.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_3", HERE.parent / "RE-008-node115-staking-identity-batch-3/verify.py")
batch_3 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_3)
base = batch_3.base
require = base.require

PLT32, GOTPCREL = base.PLT32, base.GOTPCREL
MEMCMP, FREE_BALANCE, DELEGATED = 0x64DFB50, 0x64E7B50, 0x64E7980
OPCODES = {PLT32: [b"\xe8"], GOTPCREL: [b"\xff\x15", b"\x48\x8b\x2d", b"\x48\x8b\x1d"]}  # call, mov rbp, mov rbx

base.HERE = HERE
base.FUNCTIONS = {
    "request_withdrawal": (0x3C3BBD0, 0x3C3BF47, [
        (0x6A, GOTPCREL, "memcmp", MEMCMP, "memcmp, lock lookup"),
        (0x114, PLT32, "search", 0x4556850, "ring search, lock lookup (contract)"),
        (0x1C6, GOTPCREL, "free_balance_slot", FREE_BALANCE, "free balance, 0x3c3bf50"),
        (0x229, GOTPCREL, "memcmp", MEMCMP, "memcmp, balance lookup"),
        (0x2E9, PLT32, "search", 0x4556850, "ring search, balance lookup (contract)"),
        (0x361, PLT32, "enqueue", 0x36CB770, "queue insert (contract)")]),
    "free_balance": (0x3C3BF50, 0x3C3C252, [
        (0x51, GOTPCREL, "memcmp", MEMCMP, "memcmp, balance lookup"),
        (0x10B, PLT32, "search", 0x4556850, "ring search, balances (contract)"),
        (0x17B, GOTPCREL, "delegated_wei", DELEGATED, "delegated total, 0x4221a90"),
        (0x223, GOTPCREL, "memcmp", MEMCMP, "memcmp, pending lookup"),
        (0x285, PLT32, "search", 0x4557AD0, "ring search, pending (contract)")]),
}
# Source edits that must stop the named function from matching.
base.SOURCE_CONTROLS = [
    ("request_withdrawal", "StakingLongTerm = 0x141", "StakingLongTerm = 0x140"),
    ("request_withdrawal", "InsufficientBalance = 0x142", "InsufficientBalance = 0x144"),
    ("request_withdrawal", "*now < until", "*now <= until"),
    ("request_withdrawal", "        account.locked_until = None;\n", ""),
    ("request_withdrawal", "total > free_balance_slot", "total >= free_balance_slot"),
    ("request_withdrawal", "(state, &user, false)", "(state, &user, true)"),
    ("request_withdrawal", "false).unwrap_or(0)", "false).unwrap_or(1)"),
    ("request_withdrawal", "head: [u64; 30]", "head: [u64; 31]"),
    ("request_withdrawal", ".checked_add(fee_total)", ".checked_sub(fee_total)"),
    ("free_balance", "Delegations([u64; 39])", "Delegations([u64; 40])"),
    ("free_balance", "by_maturity: [u64; 4]", "by_maturity: [u64; 5]"),
    ("free_balance", "total.saturating_sub(pending.wei)", "total.wrapping_sub(pending.wei)"),
    ("free_balance", "total.saturating_sub(pending.wei)", "total.saturating_sub(pending.count)"),
    ("free_balance", "    if ignore_pending {", "    if !ignore_pending {"),
    ("free_balance", "liquid.checked_add(", "liquid.checked_sub("),
]


def check_bindings(name, target, relocations):
    """Every compiler relocation must have the planned kind, callee and target destination."""
    start, _, plan = base.FUNCTIONS[name]
    require(len(relocations) == len(plan), f"{name} relocation count")
    for (at, kind, addend, symbol), (offset, want, fragment, address, _) in zip(relocations, plan):
        require((at, kind, addend) == (offset, want, -4) and fragment in symbol, f"{name} relocation {at:#x} {symbol}")
        require(any(target[at - len(o):at] == o for o in OPCODES[kind]), f"{name} opcode {at:#x}")
        require(start + at + 4 + struct.unpack_from("<i", target, at)[0] == address, f"{name} destination {at:#x}")


base.check_bindings = check_bindings


def check_slots(node):
    """The two RELATIVE slots, and the dynamic symbol bound to the third."""
    require(node.relative(FREE_BALANCE) == 0x3C3BF50, "free balance slot")
    require(node.relative(DELEGATED) == 0x4221A90, "delegated total slot")
    section = {s["name"]: node.data[s["offset"]:s["offset"] + s["size"]]
               for s in node.sections if s["name"] in (".rela.dyn", ".dynsym", ".dynstr")}
    index = next(info >> 32 for at, info, _ in struct.iter_unpack("<QQq", section[".rela.dyn"]) if at == MEMCMP)
    name, = struct.unpack_from("<I", section[".dynsym"], 24 * index)
    require(section[".dynstr"][name:].startswith(b"memcmp\0"), "memcmp slot")


if __name__ == "__main__":
    check_slots(base.Node())
    base.main()

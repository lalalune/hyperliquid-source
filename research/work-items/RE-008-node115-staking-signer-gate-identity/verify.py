#!/usr/bin/env python3
"""Rebuild gate.rs and compare the complete #115 signer gate.

Uses the verifier of RE-008-node115-staking-lock-and-debit-identity, with the object reader of
RE-008-node115-staking-address-set-writers, which names the local functions a call reaches.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


v = load("staking_lock_and_debit", "RE-008-node115-staking-lock-and-debit-identity")
v.base.Object = load("staking_address_set_writers", "RE-008-node115-staking-address-set-writers").Object
PLT32, GOTPCREL = v.PLT32, v.GOTPCREL
NEXT, STATUS_DROP = 0x37C5980, 0x3D08DF0
# RELATIVE slots: slot -> function.
SLOTS = {0x64E8D08: 0x4224B30, 0x64DF4C0: 0x1680CAB}

v.HERE = HERE
v.UNITS = {"gate.rs": 5}
v.OPCODES = {PLT32: [b"\xe8"], GOTPCREL: [b"\xff\x15", b"\x4c\x8b\x25"]}
v.FUNCTIONS = {
    "is_validator_signer": ("gate.rs", "is_validator_signer", 0x3C3B2B0, 0x3C3B783, [
        (0x33, PLT32, "history_row", 0x3BE6F50, "stake history lookup"),
        (0x54, GOTPCREL, "eligible_signers", 0x64E8D08, "eligible validators' signers"),
        (0x84, GOTPCREL, "memcmp", v.MEMCMP, "load memcmp, signer tree"),
        (0x188, PLT32, "4next", NEXT, "first allowed validator"),
        (0x215, GOTPCREL, "memcmp", v.MEMCMP, "profile tree"),
        (0x283, PLT32, "drop_in_place$LT$p..Status", STATUS_DROP, "drop the unused refusal, tree"),
        (0x2DD, PLT32, "4next", NEXT, "next allowed validator, tree"),
        (0x302, PLT32, "drop_in_place$LT$p..Status", STATUS_DROP, "drop the refusal, tree miss"),
        (0x315, PLT32, "binary_search_by", 0x4553FD0, "ring search, signers"),
        (0x353, GOTPCREL, "_rjem_sdallocx", v.SDALLOCX, "release the signer ring"),
        (0x393, PLT32, "drop_in_place$LT$p..Status", STATUS_DROP, "drop the refusal, ring miss"),
        (0x39B, PLT32, "4next", NEXT, "next allowed validator, ring"),
        (0x3C0, PLT32, "binary_search_by", 0x4554CB0, "ring search, profiles"),
        (0x3FB, PLT32, "drop_in_place$LT$p..Status", STATUS_DROP, "drop the unused refusal, ring"),
        (0x468, PLT32, "BTreeMap", 0x392CC20, "drop the signer tree"),
        (0x48E, PLT32, "drop_in_place$LT$p..Status", STATUS_DROP, "drop the refusal, no profiles"),
        (0x496, PLT32, "4next", NEXT, "next allowed validator, no profiles"),
        (0x4C1, PLT32, "drop_in_place$LT$p..l1_map..L1Map", 0x3CF03E0, "drop the signer map, unwinding"),
        (0x4C9, PLT32, "_Unwind_Resume", v.UNWIND, "resume unwinding"),
        (0x4CF, GOTPCREL, "panic_in_cleanup", 0x64DF4C0, "panic during cleanup")]),
}
v.CALLEES = {("is_validator_signer", at): size
             for at, size in {0x188: 534, 0x315: 459, 0x3C0: 455, 0x4C1: 39}.items()}
v.SOURCE_CONTROLS = [("is_validator_signer", a, b) for a, b in [
    ("Wide([u128; 6])", "Wide([u64; 13])"),
    (".ok_or(Status::UnknownValidator)?", ".ok_or_else(|| Status::UnknownValidator)?"),
    ("matches!(&state.signer_of(&validator), Ok(s) if s == signer)",
     "state.signer_of(&validator).is_ok_and(|s| s == *signer)"),
    ("        pub fn contains_key", "        #[inline]\n        pub fn contains_key"),
    ("unknown_00: [u64; 7]", "unknown_00: [u64; 8]"),
    ("if state.allow_all_validators", "if !state.allow_all_validators"),
]]


if __name__ == "__main__":
    node = v.base.Node()
    for slot, target in SLOTS.items():
        v.require(node.relative(slot) == target, f"slot {slot:#x}")
    v.main()

#!/usr/bin/env python3
"""Rebuild probe.rs and compare the complete #115 validator action entry.

Uses the verifiers of batches 1 to 6, with the ThinLTO build of batch 6.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_6", HERE.parent / "RE-008-node115-staking-identity-batch-6/verify.py")
batch_6 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_6)
batch_4, base = batch_6.batch_4, batch_6.base
require = base.require

PC32, PLT32, GOTPCREL = 2, base.PLT32, base.GOTPCREL
batch_4.OPCODES[PC32] = [b"\x48\x8d\x0d"]  # lea rcx
batch_4.OPCODES[GOTPCREL] = [b"\xff\x15", b"\x4c\x8b\x3d"]  # call, mov r15
CALLER_AT, DROP = 0x644D9D8, 0x2C94F00
SLOTS = {0x64E4F48: 0x3C3F5A0, 0x64E7F00: 0x3C377B0, 0x64E7F08: 0x3C3B8E0, 0x64E7F10: 0x3C3D480}

NAME = batch_6.NAME = batch_6.SYMBOL = "validator_action"
base.HERE = HERE
base.FLAGS = [*base.FLAGS, "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
base.FUNCTIONS = {
    NAME: (0x2C77640, 0x2C77BA5, [
        (0xCF, GOTPCREL, "current_signer", 0x64E4F48, "current signer, 0x3c3f5a0 (contract)"),
        (0x147, PC32, ".data.rel.ro", CALLER_AT, "caller location, impl_user.rs:195:40"),
        (0x155, GOTPCREL, "permits_signer_change", 0x64E7F00, "signer change guard, 0x3c377b0 (contract)"),
        (0x1A5, GOTPCREL, "memcmp", batch_4.MEMCMP, "memcmp, allowed set"),
        (0x357, PLT32, "drop_error", DROP, "drop the unused error (contract)"),
        (0x383, GOTPCREL, "undelegated_balance", 0x64E7F08, "undelegated balance, 0x3c3b8e0 (contract)"),
        (0x3C9, PLT32, "clone", 0x2CD8480, "clone the action"),
        (0x3FE, GOTPCREL, "apply_action", 0x64E7F10, "validator lifecycle, 0x3c3d480 (contract)"),
        (0x4B8, PLT32, "delegate", 0x2C6BAD0, "delegate to self (contract)"),
        (0x53F, PLT32, "drop_error", DROP, "drop the delegation error (contract)")]),
}
# Source edits that must stop the function from matching.
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("DisabledOnChain = 0x92", "DisabledOnChain = 0x93"),
    ("NoNativeToken = 0x10a", "NoNativeToken = 0x109"),
    ("DelegationsDisabled = 0x10c", "DelegationsDisabled = 0x10f"),
    ("InvalidInput = 0x155", "InvalidInput = 0x156"),
    ("const LIMIT: u64 = 0xccccccccccccccc;", "const LIMIT: u64 = 0xccccccccccccccd;"),
    ("if wei < requirement {", "if wei <= requirement {"),
    ("(&self.staking, *user) < wei {", "(&self.staking, *user) <= wei {"),
    ("if requirement != 0 || wei != 0 {", "if wei != 0 {"),
    ("if !self.open && !self.allowed", "if self.open && !self.allowed"),
    (" && !staking.permits(chain, user) {", " || !staking.permits(chain, user) {"),
    ("if chain == 0 && ip.is_some() {", "if ip.is_some() {"),
    ("            if wei != 0 {\n                // The", "            {\n                // The"),
]]


def check_data(node):
    """Caller location and pointer slots named by the plan."""
    length, *place = struct.unpack("<QII", node.read(CALLER_AT + 8, 16))
    require(place == [195, 40], "location")
    require(node.read(node.relative(CALLER_AT), length) == b"l1/src/exchange/impl_user.rs", "file")
    for slot, function in SLOTS.items():
        require(node.relative(slot) == function, f"slot {slot:#x}")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()

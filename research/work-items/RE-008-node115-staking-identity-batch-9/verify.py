#!/usr/bin/env python3
"""Rebuild probe.rs and compare the complete #115 inline signer-admission gate.

Uses the verifier of batch 2, with its pinned crates.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_2", HERE.parent / "RE-008-node115-staking-identity-batch-2/verify.py")
batch_2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_2)
require = batch_2.require

PC32, PLT32, GOTPCREL = batch_2.PC32, batch_2.PLT32, batch_2.GOTPCREL
CALL, NEAR, RAX, R12 = b"\xff\x15", b"\xe8", b"\x48\x8b\x05", b"\x4c\x8b\x25"
TABLE, VTABLE = 0x60A070, 0x642FA80

NAME = "admit_inline"
batch_2.HERE = HERE
batch_2.FUNCTIONS = {
    NAME: (0x2BDB230, 0x2BDB5AB, [
        (0x31, GOTPCREL, CALL, "signer_class", 0x64E7860, "signer class getter"),
        (0x48, PC32, b"\x48\x8d\x0d", ".rodata.admit", TABLE, "class jump table"),
        (0x63, GOTPCREL, CALL, "is_active_signer", 0x64E4E38, "active validator lookup"),
        (0x93, GOTPCREL, R12, "MAINNET_LISTED", 0x64DFFF8, "chain 3 set"),
        (0xBC, PLT32, NEAR, "3get", 0x4716B00, "IndexMap::get, agents"),
        (0x124, PLT32, NEAR, "4hash", 0x4717440, "IndexMap::hash, row members"),
        (0x150, PLT32, NEAR, "4find", 0x3EE6740, "RawTable::find, row members"),
        (0x206, PLT32, NEAR, "4hash", 0x4717440, "IndexMap::hash, second map"),
        (0x236, PLT32, NEAR, "4find", 0x3EE69C0, "RawTable::find, second map"),
        (0x29B, GOTPCREL, R12, "OTHER_LISTED", 0x64E0000, "other chains' set"),
        (0x2CE, GOTPCREL, RAX, "MAINNET_LISTED", 0x64DFFF8, "chain 3 set height"),
        (0x322, GOTPCREL, RAX, "OTHER_LISTED", 0x64E0000, "other chains' set height"),
        (0x333, PLT32, NEAR, "search", 0x149E4B0, "B-tree search (contract)"),
        (0x35B, PC32, b"\x48\x8d\x0d", ".data.rel.ro", VTABLE, "initialiser closure vtable"),
        (0x362, PC32, b"\x4c\x8d\x05", ".data.rel.ro", VTABLE + 0x28, "Once::call_once_force source location"),
        (0x372, GOTPCREL, CALL, "Once4call", 0x64DF9F0, "std Once::call")]),
}
# Source edits that must stop the function from matching.
batch_2.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("NotValidator = 0x7f", "NotValidator = 0x7e"),
    ("Refused = 0x81", "Refused = 0x82"),
    ("UnknownUser(Address) = 0x5b", "UnknownUser(Address) = 0x5c"),
    ("or_listed as u8 != 0 && is_listed(", "or_listed && is_listed("),
    ("or_listed as u8 != 0 && is_listed(", "is_listed("),
    ("Chain::Mainnet => &MAINNET_LISTED", "Chain::Testnet => &MAINNET_LISTED"),
    ("|| self.in_second(user)", ""),
    ("return Ok(owner);", "return Ok(user);"),
    ("Member([u64; 15])", "Member([u64; 14])"),
    ("Extra([u64; 10])", "Extra([u64; 11])"),
    ("[u8; 0x510 - 0xa8]", "[u8; 0x518 - 0xa8]"),
    ("[u8; 0x3f08 - 0x3bc8]", "[u8; 0x3f10 - 0x3bc8]"),
]]


def check_data(node, jumps):
    """Slots, jump table, closure vtable and once-call location in the node."""
    for slot, address in batch_2.SLOTS.items():
        require(node.relative(slot) == address, f"slot {slot:#x}")
    start = batch_2.FUNCTIONS[NAME][0]
    stored = struct.unpack("<4i", node.read(TABLE, 16))
    require(jumps == {NAME: [TABLE + s - start for s in stored]}, "jump table")
    require(node.read(VTABLE, 24) == struct.pack("<QQQ", 0, 8, 8), "closure has no drop, one pointer")
    require(struct.unpack("<QII", node.read(VTABLE + 0x30, 16)) == (76, 219, 20), "once-call location")
    path = node.read(node.relative(VTABLE + 0x28), 76)
    require(path.endswith(b"library/std/src/sync/once.rs"), f"location file {path}")


batch_2.check_data = check_data

if __name__ == "__main__":
    batch_2.main()

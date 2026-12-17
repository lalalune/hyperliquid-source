#!/usr/bin/env python3
"""Rebuild probe.rs and compare the #115 proposal pruning function.

Uses the verifiers of batches 1 to 10, with the ThinLTO build of batch 6 and
the constant comparison of batch 10.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_10", HERE.parent / "RE-008-node115-staking-identity-batch-10/verify.py")
batch_10 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_10)
batch_4, base = batch_10.batch_4, batch_10.base
require = base.require

PC32, PLT32, GOTPCREL = batch_10.PC32, base.PLT32, base.GOTPCREL
batch_4.OPCODES[PC32] = []
# call
batch_4.OPCODES[GOTPCREL] = [b"\xff\x15"]
# Pointer slots and the functions they hold.
SLOTS = {0x64e9648: 0x43bc590, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}

base.HERE = HERE
base.FUNCTIONS = {
    "prune": (0x3c33520, 0x3c33f07, [
        (0x1A4, PLT32, "tree_step", 0x37C2CC0, "B-tree iterator step (contract)"),
        (0x20B, GOTPCREL, "grow_one", 0x64E9648, "grow the id list (contract)"),
        (0x35F, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x3CC, PLT32, "binary_search_by", 0x455BA20, "ring search, proposals (contract)"),
        (0x4F3, PLT32, "remove_kv", 0x3712B30, "tree removal (contract)"),
        (0x5D4, PLT32, "wrap_copy", 0x4575960, "close the gap in the ring (contract)"),
        (0x77A, PLT32, "from_i", 0x3DC0A10, "proposals, tree to list (contract)"),
        (0x79C, PLT32, "Drop", 0x3931CE0, "drop the old proposal tree (contract)"),
        (0x8CA, PLT32, "put", 0x3CD9EE0, "proposal insert (contract)"),
        (0x8DF, PLT32, "drop_in_place", 0x3D0EA20, "drop a proposal"),
        (0x8FF, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0x979, PLT32, "drop_in_place", 0x3D0EA20, "drop a proposal"),
        (0x981, GOTPCREL, "panic_in_cleanup", 0x64DF4C0, "panic while unwinding"),
        (0x99F, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0x9A7, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding"),
        (0x9C8, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0x9D5, PLT32, "drop_in_place", 0x3CF0030, "drop the returned map (contract)"),
        (0x9DD, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding"),
        (0x9E3, GOTPCREL, "panic_in_cleanup", 0x64DF4C0, "panic while unwinding")]),
}
batch_10.CONSTANTS.clear()
# Source edits that must stop the function from matching.
NAME = "prune"
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("if *now >= proposal.end {", "if *now > proposal.end {"),
    ("if *now >= proposal.end {", "if *now < proposal.end {"),
    ("                    push_id(&mut expired, id);\n", ""),
    ("rows.remove(idx)", "rows.swap_remove_back(idx)"),
    ("self.demote(32)", "self.demote(31)"),
    ("            self.demote(32);\n", ""),
    ("                    out.put(id, proposal);\n", "                    drop(proposal);\n"),
    ("a: [u64; 38],", "a: [u64; 39],"),
    ("        quorum: Wei,\n", "        quorum: [Wei; 2],\n"),
]]


def check_data(node):
    """The pointer slots named by the plan."""
    for slot, target in SLOTS.items():
        require(node.relative(slot) == target, f"slot {slot:#x}")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()

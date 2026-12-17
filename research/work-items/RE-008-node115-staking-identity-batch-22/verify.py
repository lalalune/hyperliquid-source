#!/usr/bin/env python3
"""Rebuild probe.rs and compare the #115 end of block step of staking.

Uses the verifiers of batches 1 to 10, with the ThinLTO build of batch 6 and
the constant comparison of batch 10. The number of codegen units is left at
cargo's default, as in the node.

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
# lea, movaps, mov
batch_4.OPCODES[PC32] = [b"\x48\x8d\x05", b"\x0f\x28\x05", b"\x8b\x05", b"\x48\x8d\x3d", b"\x48\x8d\x0d",
    b"\x4c\x8d\x05"]
# call
batch_4.OPCODES[GOTPCREL] = [b"\xff\x15"]
# Source locations: file, line, column.
LOCATIONS = {0x63FE278: (b"/library/std/src/sync/once.rs", 219, 20)}
NAMES = {0x7BBE59: b"c_staking_stage_reward", 0x7BBE6F: b"c_staking_distribute_staged_rewards",
         0x7BBEE3: b"decay_staking"}
# Pointer slots and the functions they hold.
SLOTS = {0x64df9f0: 0x5c87d50, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
# Relocations into the middle of a lazy static, at its once state.
ADDENDS = {0x6ea: 0x14, 0xa38: 0x14}

base.HERE = HERE
base.FLAGS = [flag for flag in base.FLAGS if not flag.startswith("-Ccodegen-units")]
base.FUNCTIONS = {
    "end_block": (0x3c3f780, 0x3c403f7, [
        (0x13E, PC32, "Lanon", 0x7BBE59, "name c_staking_stage_reward"),
        (0x159, PC32, "LCPI", 0x453530, "guard constants 0.01 and 0.05"),
        (0x1B9, PLT32, "BucketGuard3run", 0x422C320, "stage step: guard, run when due (contract)"),
        (0x2F4, PC32, "Lanon", 0x7BBE6F, "name c_staking_distribute_staged_rewards"),
        (0x30F, PC32, "LCPI", 0x453530, "guard constants 0.01 and 0.05"),
        (0x355, PLT32, "BucketGuard3run", 0x422ABF0, "distribute step: guard, run when due (contract)"),
        (0x3AA, PLT32, "Pending7release", 0x420BBA0, "release by round (contract)"),
        (0x501, PLT32, "Staking8snapshot", 0x420B9C0, "start the next epoch (contract)"),
        (0x511, PLT32, "Epochs2at", 0x3BE6F50, "epoch of a round (contract)"),
        (0x62E, PLT32, "from_iter", 0x3D6C410, "collect the signers to forget (contract)"),
        (0x6EA, PC32, "settings4FLAG", 0x64F01D8, "state of the process-wide value"),
        (0x714, PLT32, "BTreeMap", 0x3902890, "take a leaving signer out of the tree (contract)"),
        (0x74C, PLT32, "binary_search_by", 0x455A9E0, "find a leaving signer in the ring (contract)"),
        (0x810, PLT32, "wrap_copy", 0x4577220, "close the gap in the ring (contract)"),
        (0x925, PLT32, "from_iter", 0x3DB04C0, "tree to list (contract)"),
        (0x9A7, PLT32, "dying_next", 0x3904F30, "step of the old tree drop"),
        (0xA01, PLT32, "BTreeMap", 0x39038F0, "remove from the jailed set (contract)"),
        (0xA1C, PC32, "settings4FLAG", 0x64F01C0, "the process-wide value"),
        (0xA38, PC32, "settings4FLAG", 0x64F01D8, "state of the process-wide value"),
        (0xA47, PC32, "anon.", 0x63FE250, "first-use closure vtable"),
        (0xA4E, PC32, "anon.", 0x63FE278, "first-use caller location"),
        (0xA54, GOTPCREL, "Once4call", 0x64DF9F0, "std Once::call"),
        (0xA7B, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0xB40, PC32, "Lanon", 0x7BBEE3, "name decay_staking"),
        (0xB5B, PC32, "LCPI", 0x453530, "guard constants 0.01 and 0.05"),
        (0xB7B, PLT32, "BucketGuard3run", 0x422A630, "decay step: guard, run when due (contract)"),
        (0xC4B, GOTPCREL, "_rjem_sdallocx", 0x64DF4A0, "deallocate"),
        (0xC58, PLT32, "drop_in_place", 0x3CFE570, "drop the paid map (contract)"),
        (0xC65, PLT32, "drop_in_place", 0x3CFC110, "drop the staged map (contract)"),
        (0xC6D, PLT32, "_Unwind_Resume", 0x63F0A50, "resume unwinding"),
        (0xC73, GOTPCREL, "panic_in_cleanup", 0x64DF4C0, "panic in cleanup")]),
}
batch_10.CONSTANTS.clear()
batch_10.CONSTANTS.update({("end_block", at): size for at, size in {
    0x13e: 22, 0x159: 16, 0x2f4: 35, 0x30f: 16, 0xb40: 13, 0xb5b: 16}.items()})
# Source edits that must stop the function from matching.
NAME = "end_block"
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("a: 0.01, b: 0.05,", "a: 0.01, b: 0.06,"),
    ("let due = bucket > self.last;", "let due = bucket >= self.last;"),
    ("now.millis().max(0)", "now.millis()"),
    ("self.time.frac / 1_000_000", "self.time.frac / 1_000"),
    ("\"c_staking_stage_reward\"", "\"c_staking_stage_rewarb\""),
    ("round >= if wrapped", "round > if wrapped"),
    ("None => true,", "None => false,"),
    ("                self.snapshot(round);\n", ""),
    ("self.pending.release(round);", "self.pending.release(self.round);"),
    ("self.epochs.at(self.round)", "self.epochs.at(self.epochs.other)"),
    ("                    self.jailed.remove(&id);\n", ""),
    ("self.demote(32)", "self.demote(31)"),
    ("            self.decay_stakes(now);\n", ""),
    ("        other: u64,\n", "        other: [u64; 2],\n"),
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
    """The source location, names, constants and pointer slots named by the plan."""
    for at, (path, *place) in LOCATIONS.items():
        length, *found = struct.unpack("<QII", node.read(at + 8, 16))
        require(found == place, f"location {at:#x}")
        require(node.read(node.relative(at), length).endswith(path), f"location file {at:#x}")
    for at, name in NAMES.items():
        require(node.read(at, len(name)) == name, f"name {at:#x}")
    require(struct.unpack("<2d", node.read(0x453530, 16)) == (0.01, 0.05), "guard constants")
    for slot, target in SLOTS.items():
        require(node.relative(slot) == target, f"slot {slot:#x}")


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    check_data(_node)
    base.main()

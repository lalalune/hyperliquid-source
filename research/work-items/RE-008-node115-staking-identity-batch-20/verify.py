#!/usr/bin/env python3
"""Rebuild probe.rs and compare the #115 delegation change function.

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
# mov
batch_4.OPCODES[GOTPCREL] = [b"\x4c\x8b\x35", b"\x48\x8b\x1d"]

base.HERE = HERE
base.FUNCTIONS = {
    "change_delegation": (0x3c34fd0, 0x3c35a0e, [
        (0xB2, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x152, PLT32, "binary_search_by", 0x4557AD0, "ring search, active and leaving rows (contract)"),
        (0x176, PLT32, "Epochs", 0x3BE6F50, "epoch lookup (contract)"),
        (0x202, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x2D1, PLT32, "account_entry", 0x3CD7640, "account entry (contract)"),
        (0x361, PLT32, "undelegate", 0x4221510, "undelegate (contract)"),
        (0x3A3, PLT32, "remove_stake", 0x42258D0, "remove stake (contract)"),
        (0x3FF, PLT32, "get_mut", 0x3903D90, "runtime row, tree (contract)"),
        (0x479, PLT32, "binary_search_by", 0x4554CB0, "ring search, profiles (contract)"),
        (0x505, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x5B8, PLT32, "binary_search_by", 0x4555050, "ring search, runtime rows (contract)"),
        (0x671, PLT32, "3get", 0x3900830, "account, tree (contract)"),
        (0x686, PLT32, "binary_search_by", 0x4556850, "ring search, accounts (contract)"),
        (0x716, GOTPCREL, "memcmp", 0x64DFB50, "memcmp"),
        (0x7D2, PLT32, "binary_search_by", 0x4557AD0, "ring search, active and leaving rows (contract)"),
        (0x821, PLT32, "binary_search_by", 0x4555050, "ring search, runtime rows (contract)"),
        (0x876, PLT32, "delegations_of", 0x3CC6990, "delegations of a user (contract)"),
        (0x886, PLT32, "delegation_to", 0x3CC6020, "delegation to a validator (contract)"),
        (0x8DE, PLT32, "account_entry", 0x3CD7640, "account entry (contract)"),
        (0x981, PLT32, "delegate", 0x4221F40, "delegate (contract)"),
        (0x9B9, PLT32, "add_stake", 0x4225A30, "add stake (contract)")]),
}
batch_10.CONSTANTS.clear()
# Source edits that must stop the function from matching.
NAME = "change_delegation"
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("if !keep_lock && self.profiles", "if keep_lock && self.profiles"),
    ("|p| p.disabled == 1)", "|p| p.disabled != 0)"),
    ("else { break 'no_profile };", "else { return Err(UserError::NoEpoch) };"),
    ("                        if row.disabled {\n                            return Err(UserError::Disabled);\n"
     "                        }\n", ""),
    ("liquid.minus(held(&self.pending, user))", "held(&self.pending, user).minus(liquid)"),
    ("Wei(self.0.saturating_sub(o.0))", "Wei(self.0.wrapping_sub(o.0))"),
    ("self.add_stake(validator, wei);", "self.add_stake(user, wei);"),
    ("                        self.remove_stake(validator, wei);\n", ""),
    ("if user == { validator }", "if user != { validator }"),
    ("d.wei >= self.min_self)", "d.wei > self.min_self)"),
    ("if !enough {", "if enough {"),
    ("row.disabled = true;", "row.disabled = false;"),
    ("        rule: Rule,\n        account: Entry<'a, Address, Account>,",
     "        account: Entry<'a, Address, Account>,\n        rule: Rule,"),
    ("NoProfile = 0x95,", "NoProfile = 0x96,"),
]]


if __name__ == "__main__":
    _node = base.Node()
    batch_4.check_slots(_node)
    base.main()

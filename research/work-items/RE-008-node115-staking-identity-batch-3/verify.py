#!/usr/bin/env python3
"""Rebuild probe.rs and compare the complete #115 active-validator check.

Uses the verifiers of batches 1 and 2 with this packet's function and controls.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_2", HERE.parent / "RE-008-node115-staking-identity-batch-2/verify.py")
batch_2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch_2)
base = batch_2.base


class Object(base.Object):
    """Names section symbols after their section, so local callees can be recognised."""

    def function(self, name):
        found = super().function(name)
        return found and (found[0], batch_2.named(self, name, found[1]))


base.Object = Object
NAME = "is_active_validator"
base.HERE = HERE
base.FUNCTIONS = {
    NAME: (0x36C8430, 0x36C8776, [
        (0xBE, base.PLT32, "search", 0x4551810, "ring search (contract)"),
        (0x244, base.PLT32, "tree_step", 0x37C5530, "B-tree iterator step (contract)"),
        (0x2A7, base.PLT32, "drop_error", 0x36DAE30, "error drop (contract)")]),
}
# Source edits that must stop the function from matching.
base.SOURCE_CONTROLS = [(NAME, before, after) for before, after in [
    ("NotValidator = 0x2b", "NotValidator = 0x2c"),
    ("NoSnapshot(Option<u64>) = 0x9b", "NoSnapshot(Option<u64>) = 0x9c"),
    ("Wide([u128; 6])", "Wide([u64; 13])"),
    ("head: [u64; 4]", "head: [u64; 3]"),
    ("tail: [u32; 5]", "tail: [u32; 7]"),
    ("tail: [u64; 2]", "tail: [u64; 3]"),
    ("middle: [u64; 7]", "middle: [u64; 8]"),
    ("found |= validator.signer == *signer;", "if validator.signer == *signer { return true; }"),
    ("found |= validator.signer == *signer;", "found = validator.signer == *signer;"),
    ("self.at_epoch(self.epoch)?", "self.at_epoch(self.middle[6])?"),
    (".is_ok()\n}\n\n/// Second", ".is_err()\n}\n\n/// Second"),
]]

if __name__ == "__main__":
    base.main()

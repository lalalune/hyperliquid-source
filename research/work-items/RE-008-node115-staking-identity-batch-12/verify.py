#!/usr/bin/env python3
"""Rebuild probe.rs and compare the #115 signer lookup and reward rate.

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

PC32, PLT32 = batch_10.PC32, base.PLT32
batch_4.OPCODES[PC32] = [b"\xf3\x0f\x7e\x15", b"\x66\x0f\x28\x1d", b"\xf2\x0f\x5e\x1d",  # movq, movapd, divsd
                         b"\xf2\x0f\x10\x0d", b"\xf2\x0f\x10\x15",  # movsd xmm1, xmm2
                         b"\x66\x0f\x2e\x0d", b"\xf2\x0f\x59\x05"]  # ucomisd, mulsd
INFINITY = 0x459010
VALUES = {0x459A60: 1000.0, INFINITY: float("inf"), 0x459058: 31557600.0, 0x4596B0: 0.015, 0x459420: -0.5}

base.HERE = HERE
base.FUNCTIONS = {
    "signer_key": (0x36CA5B0, 0x36CA93B, [
        (0xC0, PLT32, "position", 0x4551810, "ring search, epochs (contract)"),
        (0x2F4, PLT32, "tree_step", 0x37C5530, "B-tree iterator step (contract)")]),
    "reward_rate": (0x3C38360, 0x3C3854E, [
        (0x1E, PLT32, "Rounds", 0x3BE6F50, "stakes of the round (contract)"),
        (0x101, PLT32, "checked_sum", 0x434F110, "checked stake sum (contract)"),
        (0x11F, PC32, ".LCPI", 0x451210, "integer to float, exponents"),
        (0x12B, PC32, ".LCPI", 0x450170, "integer to float, offsets"),
        (0x174, PC32, ".LCPI", 0x459A60, "1000"),
        (0x180, PC32, ".LCPI", INFINITY, "infinity"),
        (0x193, PC32, ".LCPI", 0x459058, "seconds per year"),
        (0x1A3, PC32, ".LCPI", INFINITY, "infinity"),
        (0x1B5, PC32, ".LCPI", 0x4596B0, "0.015"),
        (0x1CD, PC32, ".LCPI", 0x459420, "-0.5")]),
}
# Compiler data that must equal the node's.
batch_10.CONSTANTS.clear()
batch_10.CONSTANTS.update({("reward_rate", at): size for at, size in {
    0x11F: 16, 0x12B: 16, 0x174: 8, 0x180: 8, 0x193: 8, 0x1A3: 8, 0x1B5: 8, 0x1CD: 8}.items()})
# Source edits that must stop the function, or its data, from matching.
base.SOURCE_CONTROLS = [
    ("signer_key", "NotActive = 0x2b", "NotActive = 0x2c"),
    ("signer_key", "NoEpoch(Option<u64>) = 0x9b", "NoEpoch(Option<u64>) = 0x9c"),
    ("signer_key", "UserError::NoEpoch(None)", "UserError::NoEpoch(Some(epoch))"),
    ("signer_key", "                found = Some(*key);\n", "                return Some(*key);\n"),
    ("signer_key", "if validator.signer != *signer {", "if validator.signer == *signer {"),
    ("signer_key", "        fn next(&mut self)", "        #[inline]\n        fn next(&mut self)"),
    ("reward_rate", "    if supply == 0 {\n        return zero;\n    }\n", ""),
    ("reward_rate", "let Some(supply) = supply else { return zero };", "let supply = supply?;"),
    ("reward_rate", "31_557_600.0 / step_secs", "31_536_000.0 / step_secs"),
    ("reward_rate", "/ 1000.0))", "/ 1001.0))"),
    ("reward_rate", ".max(0.015)", ".max(0.016)"),
    ("reward_rate", "rate * rate * -0.5", "rate * rate * -0.25"),
    ("reward_rate", "steps.is_finite()).unwrap_or(0.0)", "steps.is_finite()).unwrap_or(1.0)"),
]


def check_data(node):
    """Float constants named by the plan."""
    for at, value in VALUES.items():
        require(struct.unpack("<d", node.read(at, 8))[0] == value, f"constant {at:#x}")


if __name__ == "__main__":
    check_data(base.Node())
    base.main()

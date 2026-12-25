import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_snapshot_members115  # noqa: E402
import staking_membership_request115  # noqa: E402

TOOLS = (staking_snapshot_members115, staking_membership_request115)


def run(tool, width, source, dest=0x5A, zf=False):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = dest
    machine.regs[tool.RBX] = source
    machine.zf = zf
    machine.step(tool.Insn(0, 3, "bsr", ("r", tool.RAX), ("r", tool.RBX),
                           width=width))
    return machine


class BsrZeroFlagTests(unittest.TestCase):
    def test_nonzero_source_clears_stale_zf(self):
        for tool in TOOLS:
            for width, source, index in ((2, 0x8000, 15), (4, 1, 0),
                                         (4, 0x80000000, 31),
                                         (8, 1 << 63, 63), (8, 0x10, 4)):
                with self.subTest(tool=tool.__name__, width=width,
                                  source=source):
                    machine = run(tool, width, source, zf=True)
                    self.assertFalse(machine.zf)
                    mask = (1 << (8 * width)) - 1
                    self.assertEqual(machine.regs[tool.RAX] & mask, index)

    def test_zero_source_sets_zf_and_leaves_dest(self):
        # Intel: ZF=1 for a zero source and the destination is undefined;
        # the emulator leaves it unchanged instead of halting.
        for tool in TOOLS:
            for width in (2, 4, 8):
                with self.subTest(tool=tool.__name__, width=width):
                    machine = run(tool, width, 0, dest=0x5A, zf=False)
                    self.assertTrue(machine.zf)
                    mask = (1 << (8 * width)) - 1
                    self.assertEqual(machine.regs[tool.RAX] & mask, 0x5A)


if __name__ == "__main__":
    unittest.main()

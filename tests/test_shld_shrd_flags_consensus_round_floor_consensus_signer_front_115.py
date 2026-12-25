import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_round_floor_115  # noqa: E402
import consensus_signer_front_115  # noqa: E402

TOOLS = (consensus_round_floor_115, consensus_signer_front_115)


def run(tool, op, width, dest, src, count, use_cl=False):
    machine = tool.Machine(None)
    machine.regs[tool.RBX] = dest
    machine.regs[tool.RDX] = src
    machine.regs[tool.RCX] = count if use_cl else 0
    # Preset flags opposite to most expectations below.
    machine.cf = machine.zf = machine.sf = machine.of = True
    machine.step(tool.Insn(0, 3, op, ("r", tool.RBX), ("r", tool.RDX),
                           width=width, target=None if use_cl else count))
    return machine


class ShldShrdTests(unittest.TestCase):
    def check(self, op, width, dest, src, count, result, cf, zf, sf, of=None,
              use_cl=False):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__, op=op, width=width, count=count):
                machine = run(tool, op, width, dest, src, count, use_cl)
                self.assertEqual(machine.regs[tool.RBX], result)
                self.assertEqual(machine.cf, cf)
                self.assertEqual(machine.zf, zf)
                self.assertEqual(machine.sf, sf)
                if of is not None:
                    self.assertEqual(machine.of, of)

    def test_shld_flags_count_one(self):
        # CF = last bit out, ZF/SF from result, OF = sign change (count 1).
        self.check("shld", 4, 0x80000000, 0, 1, 0, True, True, False, True)
        self.check("shld", 8, 0x8000000000000000, 0x8000000000000000, 1, 1,
                   True, False, False, True)
        self.check("shld", 2, 0x1234, 0xABCD, 4, 0x234A, True, False, False)

    def test_shrd_flags_count_one(self):
        self.check("shrd", 4, 1, 0, 1, 0, True, True, False, False)
        self.check("shrd", 4, 0, 1, 1, 0x80000000, False, False, True, True)
        self.check("shrd", 2, 0x1234, 0xABCD, 4, 0xD123, False, False, True)

    def test_shrd_count_from_cl(self):
        self.check("shrd", 4, 1, 0, 1, 0, True, True, False, False,
                   use_cl=True)

    def test_word_count_masked_to_five_bits_not_four(self):
        # 66-prefixed shld: count mask is 31, not bits-1=15, so 17 stays 17.
        self.check("shld", 2, 0xFFFF, 0x8000, 17, 0, True, True, False)

    def test_dword_width_respected(self):
        self.check("shld", 4, 0x12345678, 0x9ABCDEF0, 8, 0x3456789A,
                   False, False, False)

    def test_count_zero_preserves_dest_and_flags(self):
        # Count 0, and count 32 at dword width (masked to 0), change nothing.
        for count in (0, 32):
            for tool in TOOLS:
                with self.subTest(tool=tool.__name__, count=count):
                    machine = run(tool, "shld", 4, 0x12345678, 0x9ABCDEF0, count)
                    self.assertEqual(machine.regs[tool.RBX], 0x12345678)
                    self.assertTrue(machine.cf)
                    self.assertTrue(machine.zf)
                    self.assertTrue(machine.sf)
                    self.assertTrue(machine.of)

    def test_dword_count_zero_zero_extends_register(self):
        for op in ("shld", "shrd"):
            for tool in TOOLS:
                with self.subTest(tool=tool.__name__, op=op):
                    machine = run(tool, op, 4, 0xFFFFFFFF12345678, 0x9ABCDEF0, 32)
                    self.assertEqual(machine.regs[tool.RBX], 0x12345678)
                    self.assertTrue(machine.cf and machine.zf and machine.sf and machine.of)

    def test_parity_follows_the_low_result_byte(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertFalse(run(tool, "shld", 4, 0x12345678, 0, 4).pf)
                self.assertTrue(run(tool, "shrd", 4, 0x300, 0, 8).pf)


if __name__ == "__main__":
    unittest.main()

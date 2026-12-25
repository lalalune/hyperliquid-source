import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402

TOOLS = (staking_snapshot_members115, staking_membership_request115)


def run(tool, op, width, dest, src, count, use_cl=False):
    machine = tool.Machine(None)
    machine.regs[tool.RBX] = dest
    machine.regs[tool.RDX] = src
    machine.regs[tool.RCX] = count if use_cl else 0
    # Preset flags opposite to most expectations below.
    machine.cf = machine.zf = machine.sf = machine.of = True
    machine.pf = False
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
                # PF = even parity of the result low byte only.
                self.assertEqual(machine.pf,
                                 bin(result & 0xFF).count("1") % 2 == 0)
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

    def test_count_from_cl(self):
        self.check("shld", 4, 0x80000000, 0, 1, 0, True, True, False, True,
                   use_cl=True)
        self.check("shrd", 4, 1, 0, 1, 0, True, True, False, False,
                   use_cl=True)

    def test_word_count_masked_to_five_bits_not_four(self):
        # 66-prefixed shld: count mask is 31, not bits-1=15, so 17 stays 17.
        self.check("shld", 2, 0xFFFF, 0x8000, 17, 0, True, True, False)

    def test_dword_width_respected(self):
        self.check("shld", 4, 0x12345678, 0x9ABCDEF0, 8, 0x3456789A,
                   False, False, False)
        self.check("shrd", 4, 0x12345678, 0x9ABCDEF0, 8, 0xF0123456,
                   False, False, True)

    def test_count_zero_clears_the_upper_half_of_a_dword_register(self):
        # The CPU writes the 32-bit destination even when the count is 0.
        for tool in TOOLS:
            for op in ("shld", "shrd"):
                with self.subTest(tool=tool.__name__, op=op):
                    machine = run(tool, op, 4, 0xDEADBEEF12345678, 0, 0)
                    self.assertEqual(machine.regs[tool.RBX], 0x12345678)
                    machine = run(tool, op, 2, 0xDEADBEEF12345678, 0, 0)
                    self.assertEqual(machine.regs[tool.RBX], 0xDEADBEEF12345678)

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
                    self.assertFalse(machine.pf)

    def test_pf_from_result_low_byte(self):
        # Result 0x100: low byte is zero (even parity) -> PF set, even
        # though the full result has an odd number of set bits.
        self.check("shld", 4, 0x80, 0, 1, 0x100, False, False, False, False)
        # Preset PF set, result 1 (odd parity) -> PF must clear.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RBX] = 2
                machine.regs[tool.RDX] = 0
                machine.pf = True
                machine.step(tool.Insn(0, 3, "shrd", ("r", tool.RBX),
                                       ("r", tool.RDX), width=4, target=1))
                self.assertEqual(machine.regs[tool.RBX], 1)
                self.assertFalse(machine.pf)

    def test_decode_shld_cl_form(self):
        # 0F A5 /r is SHLD r/m, r, CL (0F AD is the SHRD CL form).
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                code = bytes([0x0F, 0xA5, 0xD3])  # shld ebx, edx, cl
                row = tool.decode(lambda va, n: code + bytes(16), 0)
                self.assertEqual(row.op, "shld")
                self.assertEqual(row.size, 3)
                self.assertIsNone(row.target)


if __name__ == "__main__":
    unittest.main()

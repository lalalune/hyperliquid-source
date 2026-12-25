import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115 as target  # noqa: E402


class Xchg90RexBTests(unittest.TestCase):
    def step_bytes(self, code, rax=0x1111222233334444, r8=0x5555666677778888):
        buf = bytes(code) + b"\x90" * 16
        row = target.decode(lambda va, n: buf[va - 0x1000 : va - 0x1000 + n], 0x1000)
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16
        m.regs[0] = rax
        m.regs[8] = r8
        m.cf = m.zf = m.sf = m.of = m.pf = False
        m.step(row)
        return row, m

    def test_rexb_0x90_executes_xchg_r8_rax_at_16_32_64_bits(self):
        # 41 90 = xchg r8d, eax (swaps low 32 bits and zero-extends both to 64 bits)
        row32, m32 = self.step_bytes(b"\x41\x90")
        self.assertEqual(row32.op, "xchg")
        self.assertEqual(m32.regs[0], 0x0000000077778888)
        self.assertEqual(m32.regs[8], 0x0000000033334444)

        # 49 90 = xchg r8, rax (swaps full 64-bit registers)
        row64, m64 = self.step_bytes(b"\x49\x90")
        self.assertEqual(row64.op, "xchg")
        self.assertEqual(m64.regs[0], 0x5555666677778888)
        self.assertEqual(m64.regs[8], 0x1111222233334444)

        # 66 41 90 = xchg r8w, ax (swaps low 16 bits and preserves upper 48 bits)
        row16, m16 = self.step_bytes(b"\x66\x41\x90")
        self.assertEqual(row16.op, "xchg")
        self.assertEqual(m16.regs[0], 0x1111222233338888)
        self.assertEqual(m16.regs[8], 0x5555666677774444)

    def test_0x90_without_rexb_remains_nop(self):
        for code in (b"\x90", b"\x48\x90"):
            row, m = self.step_bytes(code)
            self.assertEqual(row.op, "nop")
            self.assertEqual(m.regs[0], 0x1111222233334444)
            self.assertEqual(m.regs[8], 0x5555666677778888)


if __name__ == "__main__":
    unittest.main()

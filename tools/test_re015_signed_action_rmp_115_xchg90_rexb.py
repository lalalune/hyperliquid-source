import unittest
import re015_signed_action_rmp_115 as m


def _run_one(insn_bytes, rax, r8):
    va = 0x1000
    code = insn_bytes + bytes([0xc3])
    img = type("_Img", (), {"code": staticmethod(lambda a, n: code.ljust(n, bytes([0x90]))[:n])})()
    mach = m.Machine(img)
    mach.regs[0] = rax
    mach.regs[8] = r8
    mach.step(va)
    return mach.regs[0], mach.regs[8]


class TestRexB0x90Xchg(unittest.TestCase):
    def test_41_90_exchanges_eax_r8d_and_zero_extends(self):
        rax, r8 = _run_one(bytes.fromhex("41 90"), 0x1111222233334444, 0x5555666677778888)
        self.assertEqual(rax, 0x77778888)
        self.assertEqual(r8, 0x33334444)

    def test_49_90_exchanges_rax_r8_full64(self):
        rax, r8 = _run_one(bytes.fromhex("49 90"), 0x1111222233334444, 0x5555666677778888)
        self.assertEqual(rax, 0x5555666677778888)
        self.assertEqual(r8, 0x1111222233334444)

    def test_66_41_90_exchanges_ax_r8w_preserving_upper48(self):
        rax, r8 = _run_one(bytes.fromhex("66 41 90"), 0x1111222233334444, 0x5555666677778888)
        self.assertEqual(rax, 0x1111222233338888)
        self.assertEqual(r8, 0x5555666677774444)

    def test_plain_90_and_48_90_remain_nop(self):
        for raw in ("90", "48 90", "66 90"):
            rax, r8 = _run_one(bytes.fromhex(raw), 0x1111222233334444, 0x5555666677778888)
            self.assertEqual(rax, 0x1111222233334444)
            self.assertEqual(r8, 0x5555666677778888)



    def test_opcode_low3_selects_exchange_register(self):
        for raw, reg, width in (("41 91", 9, 32), ("49 97", 15, 64), ("66 41 92", 10, 16)):
            va = 0x1000
            code = bytes.fromhex(raw) + bytes([0xc3])
            img = type("_Img", (), {"code": staticmethod(lambda a, n, c=code: c.ljust(n, bytes([0x90]))[:n])})()
            mach = m.Machine(img)
            mach.regs[0] = 0x1111222233334444
            mach.regs[reg] = 0x5555666677778888
            mach.step(va)
            mask = (1 << width) - 1
            if width == 16:
                self.assertEqual(mach.regs[0], 0x1111222233338888)
                self.assertEqual(mach.regs[reg], 0x5555666677774444)
            else:
                self.assertEqual(mach.regs[0], 0x5555666677778888 & mask)
                self.assertEqual(mach.regs[reg], 0x1111222233334444 & mask)


if __name__ == "__main__":
    unittest.main()

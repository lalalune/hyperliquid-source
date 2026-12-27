import unittest
import re015_signed_action_rmp_115 as m


class _Img:
    """Code blob mapped at `va`; fetches outside it fail loudly.

    The previous double was a lambda ignoring the address argument and
    always returning the blob prefix (NOP-padded), so a machine
    fetching at the wrong pc still executed the intended bytes.
    """

    def __init__(self, code, va):
        self._code = code
        self._va = va

    def code(self, a, n):
        offset = a - self._va
        if offset < 0 or n < 0 or offset > len(self._code):
            raise AssertionError(
                f"fetch outside image: a={a:#x} n={n} "
                f"image=[{self._va:#x}, {self._va + len(self._code):#x}]")
        return (self._code[offset:] + bytes([0x90]) * n)[:n]


def _run_one(insn_bytes, rax, r8):
    va = 0x1000
    code = insn_bytes + bytes([0xc3])
    img = _Img(code, va)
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


if __name__ == "__main__":
    unittest.main()

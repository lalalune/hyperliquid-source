import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402
import gas_auction_price  # noqa: E402

TOOLS = (gas_auction_price, funding_premium115)
RBX = 3
RCX = 1


def run(tool, code, rbx=0, rcx=0):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    machine.regs[RBX] = rbx
    machine.regs[RCX] = rcx
    machine.step(row)
    return machine


class D2ByteShiftClTests(unittest.TestCase):
    def test_shl_bl_cl_byte_only(self):
        # D2 E3: shl bl, cl
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d2e3", rbx=0x123401, rcx=5)
                self.assertEqual(m.regs[RBX], 0x123420)

    def test_shr_bl_cl(self):
        # D2 EB: shr bl, cl
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d2eb", rbx=0x123480, rcx=3)
                self.assertEqual(m.regs[RBX], 0x123410)
                self.assertFalse(m.cf)

    def test_sar_bl_cl_sign_extends_byte(self):
        # D2 FB: sar bl, cl
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d2fb", rbx=0x123480, rcx=3)
                self.assertEqual(m.regs[RBX], 0x1234F0)

    def test_count_masked_32_is_zero(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d2e3", rbx=0x123481, rcx=32)
                self.assertEqual(m.regs[RBX], 0x123481)

    def test_d3_sibling_unchanged(self):
        # D3 E3: shl ebx, cl
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(run(tool, "d3e3", rbx=1, rcx=5).regs[RBX], 0x20)


if __name__ == "__main__":
    unittest.main()

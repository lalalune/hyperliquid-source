import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402
import gas_auction_price  # noqa: E402

TOOLS = (gas_auction_price, funding_premium115,)


def run(tool, code, regs=None, flags=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for name, value in (flags or {}).items():
        setattr(machine, name, value)
    machine.step(row)
    return machine


class SalTests(unittest.TestCase):
    def test_sal_imm8(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # sal edx, 4
                m = run(tool, "c1f204", {2: 0x1FFFFFFF})
                self.assertEqual(m.regs[2], 0xFFFFFFF0)
                self.assertTrue(m.cf)

    def test_sal_one_cf_of(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # sal eax, 1: 0xC0000000 -> 0x80000000, CF=1, OF=SF^CF=0
                m = run(tool, "d1f0", {0: 0xC0000000})
                self.assertEqual(m.regs[0], 0x80000000)
                self.assertTrue(m.cf)
                self.assertFalse(m.of)
                self.assertTrue(m.sf)

    def test_sal_cl_masked_zero(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # sal edx, cl with CL=32 masks to 0: value kept, upper cleared
                m = run(tool, "d3f2", {1: 32, 2: 0xFFFFFFFF12345678})
                self.assertEqual(m.regs[2], 0x12345678)

    def test_sal_byte_and_64(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # sal al, 1
                m = run(tool, "d0f0", {0: 0x123481})
                self.assertEqual(m.regs[0] & 0xFF, 0x02)
                self.assertTrue(m.cf)
                # sal rax, 1
                m = run(tool, "48d1f0", {0: 0x4000000000000000})
                self.assertEqual(m.regs[0], 0x8000000000000000)


if __name__ == "__main__":
    unittest.main()

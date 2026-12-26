import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import gas_auction_price  # noqa: E402
import funding_premium115  # noqa: E402

TOOLS = (gas_auction_price, funding_premium115,)


def run(tool, code, regs=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(row)
    return machine


class ShldClTests(unittest.TestCase):
    def test_shld_cl_32(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # shld edx, eax, cl ; count 8
                m = run(tool, "0fa5c2", {0: 0x9ABCDEF0, 1: 8, 2: 0x12345678})
                self.assertEqual(m.regs[2], 0x3456789A)
                self.assertFalse(m.cf)

    def test_shld_cl_count_masked_and_zero(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # CL=32 masks to 0 at width 4: value kept, upper half cleared
                m = run(tool, "0fa5c2", {0: 0x9ABCDEF0, 1: 32, 2: 0xFFFFFFFF12345678})
                self.assertEqual(m.regs[2], 0x12345678)

    def test_shld_cl_64(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "480fa5c2", {0: 0xF000000000000000, 1: 4, 2: 0x0123456789ABCDEF})
                self.assertEqual(m.regs[2], 0x123456789ABCDEFF)


class ShrdImmGasTests(unittest.TestCase):
    def test_shrd_imm_gas(self):
        # shrd edx, eax, 8 (gas-auction copy only; funding-premium had it)
        m = run(gas_auction_price, "0facc208", {0: 0x9ABCDEF0, 2: 0x12345678})
        self.assertEqual(m.regs[2], 0xF0123456)


if __name__ == "__main__":
    unittest.main()

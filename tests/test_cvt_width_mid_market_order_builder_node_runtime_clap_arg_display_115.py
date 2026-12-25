import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402

MODULES = (mid_market_order_builder_115, node_runtime_clap_arg_display_115)


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class CvtWidthTests(unittest.TestCase):
    def machine(self, module):
        machine = module.Machine.__new__(module.Machine)
        machine.regs = [0] * 16
        machine.xmm = [0] * 16
        machine.cf = machine.of = None
        return machine

    def row(self, op, width, a, b):
        return types.SimpleNamespace(op=op, width=width, a=a, b=b, target=0, next=0, va=0, cc=0)

    def test_cvtsi2sd_32bit_ignores_high_bits(self):
        for module in MODULES:
            machine = self.machine(module)
            machine.regs[1] = 0xDEADBEEF_FFFFFFFE
            machine.step(self.row("cvtsi2sd", 4, ("x", 0), ("r", 1)))
            self.assertEqual(machine.xmm[0] & (1 << 64) - 1, bits(-2.0))
            machine = self.machine(module)
            machine.regs[1] = (1 << 64) - 2
            machine.step(self.row("cvtsi2sd", 8, ("x", 0), ("r", 1)))
            self.assertEqual(machine.xmm[0] & (1 << 64) - 1, bits(-2.0))

    def test_cvttsd2si_32bit_range_and_zero_extend(self):
        for module in MODULES:
            machine = self.machine(module)
            machine.xmm[1] = bits(3e9)
            machine.regs[0] = (1 << 64) - 1
            machine.step(self.row("cvttsd2si", 4, ("r", 0), ("x", 1)))
            self.assertEqual(machine.regs[0], 0x80000000)
            machine = self.machine(module)
            machine.xmm[1] = bits(-3.7)
            machine.regs[0] = (1 << 64) - 1
            machine.step(self.row("cvttsd2si", 4, ("r", 0), ("x", 1)))
            self.assertEqual(machine.regs[0], 0xFFFFFFFD)
            machine = self.machine(module)
            machine.xmm[1] = bits(3e9)
            machine.step(self.row("cvttsd2si", 8, ("r", 0), ("x", 1)))
            self.assertEqual(machine.regs[0], 3000000000)


if __name__ == "__main__":
    unittest.main()

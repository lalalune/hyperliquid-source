"""CMPSD imm8 masking and MIN/MAX SNaN quieting in the oi-cap/oi-price
x86 interpreters (node #115).

Only imm8[2:0] selects the CMPSD predicate (Intel SDM), so F2 0F C2
with imm8 0x08/0x88 is predicate 0 (EQ), not an unsupported predicate.
MINSD/MAXSD/MINSS/MAXSS return the second operand whenever either
operand is NaN, and an SNaN second operand is returned quieted.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115 as oi_cap  # noqa: E402
import oi_price_gate_115 as oi_price  # noqa: E402

MODULES = (oi_cap, oi_price)
ONE64 = 0x3FF0000000000000
SNAN64 = 0x7FF0000000000002
QNAN64 = 0x7FF8000000000002
SNAN32 = 0x7F800001
QNAN32 = 0x7FC00001
ONE32 = 0x3F800000


def run(module, op, left, right):
    machine = module.Machine.__new__(module.Machine)
    machine.xmm = [0] * 16
    machine.regs = [0] * 16
    machine.xmm[0] = (0xABCD << 64) | left
    machine.xmm[1] = right
    row = module.Insn(0x1000, 4, op, ("x", 0), ("x", 1), 8)
    machine.step(row)
    return machine.xmm[0]


class CmpsdImm8MinMaxSnanTest(unittest.TestCase):
    def test_cmpsd_imm8_high_bits_ignored(self):
        for module in MODULES:
            for imm8 in (0x00, 0x08, 0x88, 0xF8):
                code = bytes((0xF2, 0x0F, 0xC2, 0xC1, imm8)) + b"\x90" * 11
                row = module.decode(lambda va, n, code=code: code[:n], 0x1000)
                self.assertEqual(row.op, "cmpeqsd", (module.__name__, imm8))
            code = bytes((0xF2, 0x0F, 0xC2, 0xC1, 0x09)) + b"\x90" * 11
            with self.assertRaises(module.EvidenceError):
                module.decode(lambda va, n, code=code: code[:n], 0x1000)

    def test_minsd_maxsd_quiet_snan_source(self):
        for module in MODULES:
            for op in ("minsd", "maxsd"):
                got = run(module, op, ONE64, SNAN64)
                self.assertEqual(got, (0xABCD << 64) | QNAN64,
                                 (module.__name__, op))
                # SNaN destination: the (normal) source wins.
                got = run(module, op, SNAN64, ONE64)
                self.assertEqual(got, (0xABCD << 64) | ONE64,
                                 (module.__name__, op))

    def test_minss_maxss_quiet_snan_source(self):
        for module in MODULES:
            for op in ("minss", "maxss"):
                got = run(module, op, ONE32, SNAN32)
                self.assertEqual(got & 0xFFFFFFFF, QNAN32,
                                 (module.__name__, op))
                self.assertEqual(got >> 32, 0xABCD << 32,
                                 (module.__name__, op))


if __name__ == "__main__":
    unittest.main()

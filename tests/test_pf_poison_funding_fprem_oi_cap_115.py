import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_rate115
import funding_premium115
import oi_cap_predicate_115
TOOLS = (funding_rate115, funding_premium115, oi_cap_predicate_115,)


def run(tool, code, regs=None, xmm=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    machine.step(row)
    return machine


def dbl(low, high):
    pack = lambda value: struct.unpack("<Q", struct.pack("<d", value))[0]
    return pack(low) | pack(high) << 64



class PfPoisonTests(unittest.TestCase):
    def test_imul_poisons_pf_and_jp_halts(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fafc1", regs={0: 6, 1: 7})
                self.assertIsNone(m.pf)
                with self.assertRaises(tool.Halt):
                    m.condition(10)  # JP must not read stale parity

    def test_flag_op_after_imul_restores_pf(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fafc1", regs={0: 6, 1: 7})
                blob = bytes.fromhex("85c0").ljust(16, b"\x90")  # test eax, eax
                m.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertIsNotNone(m.pf)
                self.assertIn(m.condition(10), (True, False))


if __name__ == "__main__":
    unittest.main()

import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115
TOOLS = (funding_premium115,)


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



class BtsTests(unittest.TestCase):
    def test_bts_register_form_sets_bit_and_reports_old(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # bts eax, ecx with bit index 3, eax clear: CF=0, eax gets bit 3
                m = run(tool, "0fabc8", regs={0: 0, 1: 3})
                self.assertFalse(m.cf)
                self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0b1000)
                # bit already set: CF=1
                m = run(tool, "0fabc8", regs={0: 0b1000, 1: 3})
                self.assertTrue(m.cf)
                self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0b1000)


if __name__ == "__main__":
    unittest.main()

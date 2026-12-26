import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115
import funding_rate115
TOOLS = (bole_rate115, funding_rate115,)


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



class MulpdMaxpdTests(unittest.TestCase):
    def test_mulpd_lanes(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "660f59c1", xmm={0: dbl(1.5, -2.0), 1: dbl(4.0, 0.5)})
                self.assertEqual(m.xmm[0], dbl(6.0, -1.0))

    def test_maxpd_lanes(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "660f5fc1", xmm={0: dbl(1.5, -2.0), 1: dbl(4.0, -3.0)})
                self.assertEqual(m.xmm[0], dbl(4.0, -2.0))


if __name__ == "__main__":
    unittest.main()

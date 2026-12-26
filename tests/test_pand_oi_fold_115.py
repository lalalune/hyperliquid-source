import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_fold_scale_115
TOOLS = (oi_fold_scale_115,)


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



class PandTests(unittest.TestCase):
    def test_pand(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "660fdbc1", xmm={0: 0xFF00FF00FF00FF00 | (0xFF00FF00FF00FF00 << 64),
                                               1: (1 << 128) - 1})
                self.assertEqual(m.xmm[0], 0xFF00FF00FF00FF00 | (0xFF00FF00FF00FF00 << 64))


if __name__ == "__main__":
    unittest.main()

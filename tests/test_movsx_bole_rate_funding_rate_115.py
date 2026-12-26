import pathlib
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



class MovsxTests(unittest.TestCase):
    def test_movsx_byte_negative_and_positive(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fbec1", regs={1: 0x80})
                self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0xFFFFFF80)
                m = run(tool, "0fbec1", regs={1: 0x7F})
                self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0x7F)

    def test_movsx_word_negative(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fbfc1", regs={1: 0x8001})
                self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0xFFFF8001)


if __name__ == "__main__":
    unittest.main()

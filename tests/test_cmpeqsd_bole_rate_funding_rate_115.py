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



class CmpeqsdTests(unittest.TestCase):
    def test_cmpeqsd_equal(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                one = 0x3FF0000000000000
                m = run(tool, "f20fc2c100", xmm={0: one | (0xAB << 64), 1: one})
                self.assertEqual(m.xmm[0], 0xFFFFFFFFFFFFFFFF | (0xAB << 64))

    def test_cmpeqsd_unequal(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f20fc2c100", xmm={0: 0x3FF0000000000000, 1: 0x4000000000000000})
                self.assertEqual(m.xmm[0], 0)


if __name__ == "__main__":
    unittest.main()

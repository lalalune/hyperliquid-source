import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115
TOOLS = (bole_rate115,)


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



class PsrldTests(unittest.TestCase):
    def test_psrld_lanes(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "660f72d004", xmm={0: (0x80000000 << 32) | 0x10})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFFFFFFFFFF, (0x08000000 << 32) | 1)

    def test_psrld_count_at_least_32_zeroes(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "660f72d020", xmm={0: (1 << 128) - 1})
                self.assertEqual(m.xmm[0], 0)


if __name__ == "__main__":
    unittest.main()

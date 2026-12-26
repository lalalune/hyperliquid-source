import pathlib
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



class PaddPsubTests(unittest.TestCase):
    def test_paddw_wraps_per_word(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "660ffdc1", xmm={0: 0x00010002FFFFFFFF, 1: 0x0001000100010001})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFFFFFFFFFF, 0x0002000300000000)

    def test_psubw_and_psubd(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "660ff9c1", xmm={0: 0x00050003, 1: 0x00020001})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x00030002)
                m = run(tool, "660ffac1", xmm={0: (7 << 32) | 5, 1: (2 << 32) | 9})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFFFFFFFFFF, (5 << 32) | 0xFFFFFFFC)


if __name__ == "__main__":
    unittest.main()

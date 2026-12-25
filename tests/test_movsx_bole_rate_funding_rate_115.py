import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115  # noqa: E402
import funding_rate115  # noqa: E402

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
    def test_movsx_byte_negative(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fbec1", regs={1: 0x80})
                self.assertEqual(m.regs[0], 0xFFFFFF80)

    def test_movsx_word_positive_and_rex64(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fbfc1", regs={1: 0x7FFF})
                self.assertEqual(m.regs[0], 0x7FFF)
                m = run(tool, "480fbec1", regs={1: 0xFF})
                self.assertEqual(m.regs[0], 0xFFFFFFFFFFFFFFFF)


if __name__ == "__main__":
    unittest.main()

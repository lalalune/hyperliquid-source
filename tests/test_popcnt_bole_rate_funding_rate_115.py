import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115  # noqa: E402
import funding_rate115  # noqa: E402

TOOLS = (bole_rate115, funding_rate115,)


def run(tool, code, regs=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(row)
    return machine


class PopcntTests(unittest.TestCase):
    def test_popcnt_32(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f30fb8c8", {0: 0xF0F0, 1: 0xFF})  # popcnt ecx, eax
                self.assertEqual(m.regs[1], 8)
                self.assertFalse(m.zf)
                self.assertFalse(m.cf)

    def test_popcnt_zero_sets_zf(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f30fb8c8", {0: 0, 1: 0xFF})
                self.assertEqual(m.regs[1], 0)
                self.assertTrue(m.zf)

    def test_popcnt_64(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f3480fb8c8", {0: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.regs[1], 64)

    def test_bare_0fb8_rejected(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    run(tool, "0fb8c8", {0: 1})


if __name__ == "__main__":
    unittest.main()

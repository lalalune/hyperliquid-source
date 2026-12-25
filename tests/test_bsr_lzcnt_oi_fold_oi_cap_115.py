import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_fold_scale_115  # noqa: E402
import oi_cap_predicate_115  # noqa: E402

TOOLS = (oi_fold_scale_115, oi_cap_predicate_115,)


def run(tool, code, regs=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(row)
    return machine


class BsrLzcntTests(unittest.TestCase):
    def test_bsr_32(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fbdc8", {0: 0x10, 1: 0xFF})  # bsr ecx, eax
                self.assertEqual(m.regs[1], 4)
                self.assertFalse(m.zf)

    def test_bsr_zero_keeps_dest_sets_zf(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fbdc8", {0: 0, 1: 0x77})
                self.assertEqual(m.regs[1], 0x77)
                self.assertTrue(m.zf)

    def test_lzcnt_32(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f30fbdc8", {0: 1})  # lzcnt ecx, eax
                self.assertEqual(m.regs[1], 31)
                self.assertFalse(m.cf)
                m = run(tool, "f30fbdc8", {0: 0})
                self.assertEqual(m.regs[1], 32)
                self.assertTrue(m.cf)


if __name__ == "__main__":
    unittest.main()

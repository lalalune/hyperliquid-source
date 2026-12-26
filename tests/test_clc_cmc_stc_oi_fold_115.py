import pathlib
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



class ClcCmcStcTests(unittest.TestCase):
    def test_stc_then_clc(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertTrue(run(tool, "f9").cf)
                m = run(tool, "f9")
                blob = bytes.fromhex("f8").ljust(16, b"\x90")
                m.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertFalse(m.cf)

    def test_cmc_toggles(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertTrue(run(tool, "f5").cf)
                m = run(tool, "f9")
                blob = bytes.fromhex("f5").ljust(16, b"\x90")
                m.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertFalse(m.cf)


if __name__ == "__main__":
    unittest.main()

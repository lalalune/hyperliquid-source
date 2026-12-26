import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_fold_scale_115
import oi_cap_predicate_115
TOOLS = (oi_fold_scale_115, oi_cap_predicate_115,)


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



class PsrlqTests(unittest.TestCase):
    def test_psrlq_lanes(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "660f73d004", xmm={0: (0x8000000000000000) | (0x10 << 64)})
                self.assertEqual(m.xmm[0], 0x0800000000000000 | (1 << 64))


if __name__ == "__main__":
    unittest.main()

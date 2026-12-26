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



class Int3Tests(unittest.TestCase):
    def test_int3_decodes(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                blob = bytes.fromhex("cc").ljust(16, b"\x90")
                row = tool.decode(lambda va, n: blob[:n], 0)
                self.assertEqual(row.op, "int3")

    def test_int3_halts(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.Halt):
                    run(tool, "cc")


if __name__ == "__main__":
    unittest.main()

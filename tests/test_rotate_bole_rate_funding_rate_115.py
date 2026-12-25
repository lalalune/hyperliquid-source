import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115  # noqa: E402
import funding_rate115  # noqa: E402

TOOLS = (bole_rate115, funding_rate115)
RBX = 3
RCX = 1


def run(tool, code, rbx=0, rcx=0, cf=False):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    machine.regs[RBX] = rbx
    machine.regs[RCX] = rcx
    machine.cf = cf
    machine.step(row)
    return machine


class RotateTests(unittest.TestCase):
    def test_rol_ebx_1(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d1c3", rbx=0x80000001)
                self.assertEqual(m.regs[RBX], 0x00000003)
                self.assertTrue(m.cf)

    def test_ror_ebx_1_still_works(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d1cb", rbx=0x00000003)
                self.assertEqual(m.regs[RBX], 0x80000001)
                self.assertTrue(m.cf)

    def test_rcl_ebx_1_through_carry(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d1d3", rbx=0x80000000, cf=True)
                self.assertEqual(m.regs[RBX], 0x00000001)
                self.assertTrue(m.cf)

    def test_rcr_ebx_1_through_carry(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d1db", rbx=0x00000001, cf=True)
                self.assertEqual(m.regs[RBX], 0x80000000)
                self.assertTrue(m.cf)

    def test_rol_ebx_cl_and_imm(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(run(tool, "d3c3", rbx=1, rcx=5).regs[RBX], 0x20)
                self.assertEqual(run(tool, "c1c305", rbx=1).regs[RBX], 0x20)

    def test_rol_bl_byte_only(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d0c3", rbx=0x123481)
                self.assertEqual(m.regs[RBX], 0x123403)
                self.assertTrue(m.cf)

    def test_count_masked_to_zero_keeps_cf(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "d3c3", rbx=0x80000001, rcx=32, cf=True)
                self.assertEqual(m.regs[RBX], 0x80000001)
                self.assertTrue(m.cf)

    def test_shl_sibling_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(run(tool, "d1e3", rbx=0x40000000).regs[RBX], 0x80000000)


if __name__ == "__main__":
    unittest.main()

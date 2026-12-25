import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

TOOLS = (oi_fold_scale_115, oi_cap_predicate_115)


def run(tool, code, regs=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(row)
    return machine


class XchgAccumulatorTests(unittest.TestCase):
    def test_xchg_eax_ecx_91(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "91", {0: 0x11111111, 1: 0x22222222})
                self.assertEqual(m.regs[0], 0x22222222)
                self.assertEqual(m.regs[1], 0x11111111)

    def test_xchg_eax_edi_97_zero_extends(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "97", {0: 0xFFFFFFFF00000001, 7: 0xEEEEEEEE00000002})
                self.assertEqual(m.regs[0], 2)
                self.assertEqual(m.regs[7], 1)

    def test_xchg_rax_r9_rex_b(self):
        # 49 91: xchg rax, r9 (REX.W + REX.B)
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "4991", {0: 0x1122334455667788, 9: 0x99AABBCCDDEEFF00})
                self.assertEqual(m.regs[0], 0x99AABBCCDDEEFF00)
                self.assertEqual(m.regs[9], 0x1122334455667788)

    def test_xchg_ax_cx_opsize(self):
        # 66 91: xchg ax, cx leaves bits above 16 alone.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "6691", {0: 0x12341111, 1: 0x56782222})
                self.assertEqual(m.regs[0], 0x12342222)
                self.assertEqual(m.regs[1], 0x56781111)

    def test_90_still_nop_and_49_90_xchg_r8(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(run(tool, "90", {0: 7}).regs[0], 7)
                m = run(tool, "4990", {0: 7, 8: 9})
                self.assertEqual((m.regs[0], m.regs[8]), (9, 7))


if __name__ == "__main__":
    unittest.main()

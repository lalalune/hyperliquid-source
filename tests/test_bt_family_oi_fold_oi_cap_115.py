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


class BitTestFamilyTests(unittest.TestCase):
    def test_bts_reg_sets_bit_and_cf_is_old(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fabc1", {0: 5, 1: 0})  # bts ecx, eax
                self.assertEqual(m.regs[1], 0x20)
                self.assertFalse(m.cf)

    def test_btr_reg_clears_bit(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fb3c1", {0: 3, 1: 0xFF})  # btr ecx, eax
                self.assertEqual(m.regs[1], 0xF7)
                self.assertTrue(m.cf)

    def test_btc_reg_flips_bit(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fbbc1", {0: 4, 1: 0x10})  # btc ecx, eax
                self.assertEqual((m.regs[1], m.cf), (0, True))
                m = run(tool, "0fbbc1", {0: 4, 1: 0})
                self.assertEqual((m.regs[1], m.cf), (0x10, False))

    def test_bt_reg_reads_without_writing(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fa3c1", {0: 5, 1: 0x20})  # bt ecx, eax
                self.assertEqual((m.regs[1], m.cf), (0x20, True))

    def test_ba_immediate_forms(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(run(tool, "0fbae905", {1: 0}).regs[1], 0x20)   # bts ecx, 5
                self.assertEqual(run(tool, "0fbaf103", {1: 0xFF}).regs[1], 0xF7)  # btr ecx, 3
                self.assertEqual(run(tool, "0fbaf904", {1: 0}).regs[1], 0x10)   # btc ecx, 4
                m = run(tool, "0fbae105", {1: 0x20})  # bt ecx, 5
                self.assertEqual((m.regs[1], m.cf), (0x20, True))

    def test_bts_memory_signed_bit_offset(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # bts [rax], rcx with rcx=13: byte +1, bit 5.
                m = run(tool, "480fab08", {0: tool.HEAP_BASE, 1: 13})
                self.assertEqual(m.memory.read(tool.HEAP_BASE, 2), 0x2000)
                self.assertFalse(m.cf)

    def test_ba_reserved_group_rejected(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    run(tool, "0fbad905", {1: 0})  # 0F BA /3 is reserved


if __name__ == "__main__":
    unittest.main()

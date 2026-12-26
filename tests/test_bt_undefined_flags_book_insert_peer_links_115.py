#!/usr/bin/env python3
"""BT/BTS/BTR/BTC define only CF; OF/SF/ZF/PF are undefined (Intel SDM).

book_insert_ring_115 and book_peer_links_115 set only cf in the bit-test
path, leaving stale of/sf/zf/pf booleans readable by a following jcc,
cmovcc or setcc. The fix poisons the undefined flags to None and makes
condition() refuse to read a poisoned flag, while CF (the selected bit,
before any set/reset/complement) and the destination update stay exact.
"""
import importlib
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ["book_insert_ring_115", "book_peer_links_115"]


def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)


class BtUndefinedFlags(unittest.TestCase):
    def test_bt_poisons_undefined_flags_cf_defined(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                mach = m.Machine(None)
                mach.regs[0] = 0b10
                mach.regs[1] = 1
                mach.of = mach.sf = mach.zf = mach.pf = True  # stale
                mach.step(dec(m, "480fa3c8"))  # bt rax, rcx -> bit 1 set
                self.assertTrue(mach.cf)
                self.assertTrue(mach.condition(2))  # jb reads defined CF
                for cc in (0, 4, 8, 10, 12, 14):  # jo/je/js/jp/jl/jle
                    with self.assertRaises(m.Halt, msg="cc %d" % cc):
                        mach.condition(cc)

    def test_bts_btr_btc_destination_and_pre_cf(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                mach = m.Machine(None)
                mach.regs[0] = 0
                mach.step(dec(m, "480fbae807"))  # bts rax, 7
                self.assertEqual(mach.regs[0], 1 << 7)
                self.assertFalse(mach.cf)  # bit before the set
                mach.step(dec(m, "480fbaf007"))  # btr rax, 7
                self.assertEqual(mach.regs[0], 0)
                self.assertTrue(mach.cf)
                mach.step(dec(m, "480fbaf807"))  # btc rax, 7
                self.assertEqual(mach.regs[0], 1 << 7)
                self.assertFalse(mach.cf)
                with self.assertRaises(m.Halt):
                    mach.condition(4)  # je on undefined ZF

    def test_defined_flags_still_branch(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                mach = m.Machine(None)
                mach.regs[0] = 5
                mach.step(dec(m, "4839c0"))  # cmp rax, rax
                self.assertTrue(mach.zf)
                self.assertTrue(mach.condition(4))  # je
                self.assertFalse(mach.condition(12))  # jl: SF == OF == 0


if __name__ == "__main__":
    unittest.main()

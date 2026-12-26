#!/usr/bin/env python3
"""MOVLPD/MOVHPD loads merge one qword into the destination (#115).

66 0F 12 (MOVLPD) and 66 0F 16 (MOVHPD) load a qword from memory
into the low/high half of the destination and preserve the other
half, exactly like the no-prefix MOVLPS/MOVHPS forms. Both
interpreters rejected the 66 memory forms as undecodable, and
qty/quantities also decoded the invalid F3 0F 16 form as MOVLHPS.
The 66 register forms are #UD and must stay rejected.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
import quantities_price_map_115 as quantities  # noqa: E402
import qty_map_entry_115 as qty  # noqa: E402

DST = 0x2222222222222222 << 64 | 0x1111111111111111
VAL = 0x3333333333333333


class Mem:
    def read(self, addr, width):
        assert (addr, width) == (0x2000, 8)
        return VAL


def run(mod, code):
    row = mod.decode(lambda va, n: code + b"\x90" * 16, 0x1000)
    mach = mod.Machine.__new__(mod.Machine)
    mach.regs = [0] * 16
    mach.regs[0] = 0x2000
    mach.xmm = [0] * 16
    mach.xmm[0] = DST
    mach.memory = Mem()
    mach.step_vector(row, row.op)
    return mach.xmm[0]


class MovlpdMovhpdLoad(unittest.TestCase):
    def test_movlpd_load_merges_low_qword(self):
        for mod in (qty, quantities):
            for code in (bytes.fromhex("0f1200"), bytes.fromhex("660f1200")):
                self.assertEqual(run(mod, code),
                                 0x2222222222222222 << 64 | VAL)

    def test_movhpd_load_merges_high_qword(self):
        for mod in (qty, quantities):
            for code in (bytes.fromhex("0f1600"), bytes.fromhex("660f1600")):
                self.assertEqual(run(mod, code),
                                 VAL << 64 | 0x1111111111111111)

    def test_register_66_and_rep_forms_rejected(self):
        for mod in (qty, quantities):
            for code in ("660f12c1", "660f16c1", "f30f16c1", "f20f12c1"):
                c = bytes.fromhex(code)
                with self.assertRaises(Exception):
                    mod.decode(lambda va, n, c=c: c + b"\x90" * 16, 0x1000)


if __name__ == "__main__":
    unittest.main()

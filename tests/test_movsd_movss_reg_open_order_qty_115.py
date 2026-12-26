#!/usr/bin/env python3
"""MOVSD/MOVSS register forms merge into the destination (#115).

F2 0F 10/11 (MOVSD) and F3 0F 10/11 (MOVSS) with mod=3 copy only the
low qword/dword of the source; the remaining destination bits are
preserved. open_order_threshold raised on MOVSD register forms and
decoded MOVSS as a full MOVUPS copy; qty_map_entry refused MOVSS
between registers outright.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
import open_order_threshold_115 as open_order  # noqa: E402
import qty_map_entry_115 as qty  # noqa: E402

DST = [0x1111111111111111, 0x2222222222222222]
SRC = [0x3333333333333333, 0x4444444444444444]


def run_open(code):
    ins = open_order.decode_one(code + b"\x90" * 8, 0, 0x1000)
    ret = open_order.decode_one(b"\xc3" + b"\x90" * 8, 0, 0x1000 + ins.size)
    mach = open_order.Machine(None, [ins, ret])
    arena = mach.arena(0x1000, strict=False)
    mach.regs[4] = arena.base + 0x800
    mach.xmm[0], mach.xmm[1] = list(DST), list(SRC)
    mach.run(0x1000)
    return mach


class MovsdMovssRegisterForm(unittest.TestCase):
    def test_open_movsd_register_forms_merge_low_qword(self):
        for code in (bytes.fromhex("f20f10c1"), bytes.fromhex("f20f11c8")):
            mach = run_open(code)
            self.assertEqual(mach.xmm[0], [SRC[0], DST[1]])
            self.assertEqual(mach.xmm[1], SRC)

    def test_open_movss_register_form_merges_low_dword(self):
        for code in (bytes.fromhex("f30f10c1"), bytes.fromhex("f30f11c8")):
            mach = run_open(code)
            self.assertEqual(mach.xmm[0], [0x1111111133333333, DST[1]])
            self.assertEqual(mach.xmm[1], SRC)

    def test_qty_movss_register_forms_merge_low_dword(self):
        for code in (bytes.fromhex("f30f10c1"), bytes.fromhex("f30f11c8")):
            row = qty.decode(lambda va, n, c=code: c + b"\x90" * 16, 0x1000)
            mach = qty.Machine.__new__(qty.Machine)
            mach.regs = [0] * 16
            mach.xmm = [0] * 16
            mach.xmm[0] = DST[1] << 64 | DST[0]
            mach.xmm[1] = SRC[1] << 64 | SRC[0]
            mach.step_vector(row, row.op)
            self.assertEqual(mach.xmm[0], DST[1] << 64 | 0x1111111133333333)
            self.assertEqual(mach.xmm[1], SRC[1] << 64 | SRC[0])

    def test_f2_f3_on_movaps_opcodes_refused(self):
        # F2/F3 0F 28/29 is #UD (MOVSD/MOVSS are only 0F 10/11),
        # not a scalar merge or a full-width copy.
        for code in (bytes.fromhex(h) for h in
                     ("f30f28c1", "f30f29c8", "f20f28c1", "f20f29c8")):
            with self.assertRaises(open_order.EvidenceError):
                open_order.decode_one(code + b"\x90" * 8, 0, 0x1000)
            with self.assertRaises(qty.EvidenceError):
                qty.decode(lambda va, n, c=code: c + b"\x90" * 16, 0x1000)
        # Unprefixed/66h MOVAPS/MOVAPD still decode.
        for code in (bytes.fromhex("0f28c1"), bytes.fromhex("660f28c1")):
            self.assertIn(open_order.decode_one(
                code + b"\x90" * 8, 0, 0x1000).op, ("movaps", "movapd"))


if __name__ == "__main__":
    unittest.main()

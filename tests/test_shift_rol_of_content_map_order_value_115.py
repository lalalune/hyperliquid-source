#!/usr/bin/env python3
"""Shift/rotate flag semantics for two node #115 emulators.

re010_content_map_seq_visitors_115 decodes C1 /0 (rol imm8) but its
Machine.step had no rol semantics at all (Fault), and its shl dropped
CF/OF to unknown while leaving ZF/SF stale (and shifted 16-bit operands
by count % 16 instead of the masked count). order_value_lookups_115
inherits the shared decimal_scaled_u64 shift, which leaves OF unknown
even for a masked count of 1, where x86-64 defines it (shl: MSB of the
result xor CF; shr: MSB of the original operand; sar: 0), so a later
jo/jno/jl/jge saw unknown flags.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


content_map = load("re010_content_map_seq_visitors_115")
lookups = load("order_value_lookups_115")


def step_content(op, width, value, count, flags=None):
    m = content_map.Machine.__new__(content_map.Machine)
    m.r = [0] * 16
    m.r[0] = value
    m.flags = dict(z=0, c=0, s=0, o=0)
    if flags:
        m.flags.update(flags)
    ins = content_map.Insn()
    ins.va, ins.size, ins.op, ins.a, ins.b, ins.w = 0, 3, op, ("r", 0), count, width
    ins.raw, ins.rel, ins.immlen, ins.cc = b"", None, 1, None
    m.step(ins, 3)
    return m.r[0] & ((1 << width) - 1), m.flags


def shift_lookups(kind, value, count, bits, flags=None):
    m = lookups.Machine.__new__(lookups.Machine)
    m.pc = 0
    m.flags = [False, False, False, False, False]
    if flags:
        m.flags = list(flags)
    return m.shift(kind, value, count, bits), m.flags


class ContentMapShiftRolTest(unittest.TestCase):
    def test_rol_count1_sets_cf_and_of(self):
        res, f = step_content("rol", 32, 0x80000001, 1, dict(z=1, s=1))
        self.assertEqual(res, 0x00000003)
        self.assertEqual((f["c"], f["o"]), (1, 1))  # CF=LSB result, OF=MSB xor CF
        self.assertEqual((f["z"], f["s"]), (1, 1))  # rol leaves ZF/SF alone

    def test_rol_word_count_past_width(self):
        res, f = step_content("rol", 16, 0x8001, 17)  # masked 17, rotate by 1
        self.assertEqual(res, 0x0003)
        self.assertEqual(f["c"], 1)
        self.assertIsNone(f["o"])  # OF undefined for count != 1

    def test_rol_masked_count_zero_is_noop(self):
        res, f = step_content("rol", 32, 0x80000001, 32, dict(z=1, c=1, s=1, o=1))
        self.assertEqual(res, 0x80000001)
        self.assertEqual(f, dict(z=1, c=1, s=1, o=1))

    def test_shl_count1_of_and_zf_sf(self):
        res, f = step_content("shl", 32, 0x40000000, 1)
        self.assertEqual((res, f["c"], f["o"], f["z"], f["s"]), (0x80000000, 0, 1, 0, 1))
        res, f = step_content("shl", 32, 0x80000000, 1)
        self.assertEqual((res, f["c"], f["o"], f["z"], f["s"]), (0, 1, 1, 1, 0))

    def test_shl_word_masked_count_past_width(self):
        res, f = step_content("shl", 16, 0x8001, 17)  # masked 17 > width: 0, CF=0
        self.assertEqual((res, f["c"], f["z"], f["s"]), (0, 0, 1, 0))
        self.assertIsNone(f["o"])

    def test_shl_masked_count_zero_keeps_flags(self):
        res, f = step_content("shl", 64, 0x8000000000000001, 64, dict(z=1, c=1, s=1, o=1))
        self.assertEqual(res, 0x8000000000000001)
        self.assertEqual(f, dict(z=1, c=1, s=1, o=1))


class OrderValueLookupsShiftOfTest(unittest.TestCase):
    def test_shl_count1_of(self):
        res, f = shift_lookups(4, 0x40000000, 1, 32)
        self.assertEqual((res, f[0], f[3]), (0x80000000, False, True))
        res, f = shift_lookups(4, 0xC0000000, 1, 32)
        self.assertEqual((res, f[0], f[3]), (0x80000000, True, False))

    def test_shr_count1_of_is_original_msb(self):
        res, f = shift_lookups(5, 0x80000000, 1, 32)
        self.assertEqual((res, f[0], f[3]), (0x40000000, False, True))
        res, f = shift_lookups(5, 0x00000001, 1, 32)
        self.assertEqual((res, f[0], f[3]), (0, True, False))

    def test_sar_count1_of_clear(self):
        res, f = shift_lookups(7, 0x80000000, 1, 32)
        self.assertEqual((res, f[3]), (0xC0000000, False))

    def test_masked_count1_and_undefined_and_zero(self):
        _, f = shift_lookups(4, 0x40000000, 33, 32)  # 33 & 31 == 1
        self.assertEqual(f[3], True)
        _, f = shift_lookups(4, 0x40000000, 2, 32)  # OF undefined
        self.assertIsNone(f[3])
        res, f = shift_lookups(4, 0x40000000, 32, 32, flags=[True, True, True, True, True])
        self.assertEqual((res, f), (0x40000000, [True, True, True, True]))

    def test_unknown_value_stays_unknown(self):
        res, f = shift_lookups(4, None, 1, 32)
        self.assertIsNone(res)
        self.assertEqual(f, [None, None, None, None])


if __name__ == "__main__":
    unittest.main()

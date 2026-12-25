#!/usr/bin/env python3
"""CVTSI2SD/CVTTSD2SI operand width (fees) and BT memory bit offset (evm stack).

Intel SDM: CVTSI2SD converts a signed doubleword (no REX.W) or quadword
(REX.W); CVTTSD2SI truncates to a signed doubleword/quadword and yields
the indefinite value 0x80000000 / 0x8000000000000000 for NaN or
out-of-range input.  BT with a register destination masks the bit offset
modulo the operand size, but with a memory destination the offset is a
signed bit index into memory: it is not reduced modulo the operand size,
so bit 72 of a qword base (or bit -4) addresses a different byte.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_stack_memory_opcodes_115 as stack  # noqa: E402
import fees_credit_distribution_115 as fees  # noqa: E402


class _Img:
    def in_rodata(self, addr, size):
        return False


def fees_run(code, regs=None, xmm0=None):
    ins = fees.decode_one(code + b"\x90" * 8, 0, 0x1000)
    ret = fees.decode_one(b"\xc3" + b"\x90" * 8, 0, 0x1000 + ins.size)
    m = fees.Machine(_Img(), [ins, ret])
    for r, v in (regs or {}).items():
        m.regs[r] = v
    if xmm0 is not None:
        m.xmm[0][0] = struct.unpack("<Q", struct.pack("<d", xmm0))[0]
    m.run(0x1000, limit=4)
    return m


def f64(m):
    return struct.unpack("<d", struct.pack("<Q", m.xmm[0][0]))[0]


class CvtsiWidthTest(unittest.TestCase):
    def test_cvtsi2sd_32bit_negative(self):
        # f2 0f 2a c1  cvtsi2sd xmm0, ecx ; ecx = -1 as a doubleword
        m = fees_run(bytes.fromhex("f20f2ac1"), {1: 0xdeadbeef_ffffffff})
        self.assertEqual(f64(m), -1.0)

    def test_cvtsi2sd_64bit_control(self):
        # f2 48 0f 2a c1  cvtsi2sd xmm0, rcx ; rcx = -2 as a quadword
        m = fees_run(bytes.fromhex("f2480f2ac1"), {1: (1 << 64) - 2})
        self.assertEqual(f64(m), -2.0)

    def test_cvttsd2si_32bit_range_and_indefinite(self):
        # f2 0f 2c c8  cvttsd2si ecx, xmm0
        m = fees_run(bytes.fromhex("f20f2cc8"), {1: 0xdeadbeef_00000000}, xmm0=-3.9)
        self.assertEqual(m.regs[1], 0xfffffffd)  # -3, upper half zeroed
        for bad in (float("nan"), 2.0 ** 31, -(2.0 ** 31) - 1.0):
            m = fees_run(bytes.fromhex("f20f2cc8"), {}, xmm0=bad)
            self.assertEqual(m.regs[1], 0x80000000, bad)

    def test_cvttsd2si_64bit_control(self):
        # f2 48 0f 2c c8  cvttsd2si rcx, xmm0 ; NaN -> indefinite qword
        m = fees_run(bytes.fromhex("f2480f2cc8"), {}, xmm0=float("nan"))
        self.assertEqual(m.regs[1], 1 << 63)


class _Code:
    def __init__(self, code):
        self._code = code

    def code(self, va, size):
        return (self._code + bytes(16))[:size]


def bt_run(code, regs, mem_at=None, mem=b""):
    m = stack.Machine(_Code(code))
    if mem_at is not None:
        m.add_region(mem_at, 0x100)
        m.store(mem_at, len(mem), int.from_bytes(mem, "little"))
    for r, v in regs.items():
        m.regs[r] = v
    m.step(0x1000)
    return m.cf


class BtMemoryTest(unittest.TestCase):
    BASE = 0x2000_0000

    def test_bt_memory_offset_beyond_operand(self):
        # 48 0f a3 08  bt qword [rax], rcx ; rcx = 72 -> byte 9, bit 0,
        # not bit 72 mod 64 = 8 of the qword at the base
        mem = bytes([0] * 9 + [1] + [0] * 6)
        self.assertTrue(bt_run(bytes.fromhex("480fa308"),
                               {0: self.BASE, 1: 72}, self.BASE, mem))
        mem = bytes([0, 1] + [0] * 14)
        self.assertFalse(bt_run(bytes.fromhex("480fa308"),
                                {0: self.BASE, 1: 72}, self.BASE, mem))

    def test_bt_memory_negative_offset(self):
        # 0f a3 08  bt dword [rax], ecx ; ecx = -4 -> byte -1, bit 4
        mem = bytes([0x10] + [0] * 15)
        self.assertTrue(bt_run(bytes.fromhex("0fa308"),
                               {0: self.BASE + 1, 1: 0xfffffffc},
                               self.BASE, mem))

    def test_bt_register_control(self):
        # 48 0f a3 c8  bt rax, rcx ; offset is modulo 64 for a register
        self.assertTrue(bt_run(bytes.fromhex("480fa3c8"),
                               {0: 1 << 8, 1: 64 + 8}))
        self.assertFalse(bt_run(bytes.fromhex("480fa3c8"),
                                {0: 1 << 8, 1: 64 + 9}))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for node #115 evaluator defects (book_insert_ring, bridge_event_name_codec).

book_insert_ring_115:
- A zero-count shift (immediate 0, or CL masked to 0 at 32-bit width) must
  leave the destination register -- including the upper half a 32-bit write
  would zero -- and the flags untouched.
- F3 0F 10/11 is movss (one dword), not a 16-byte movups; 0F 28/29 movaps
  and 66 0F 6F movdqa require 16-byte alignment; bare 0F 6F (movq MM) and
  F2-prefixed forms must not run as 16-byte XMM moves.

bridge_event_name_codec_115:
- Without REX, a byte r/m register field of 4-7 names AH/CH/DH/BH, not
  SPL/BPL/SIL/DIL, so 88/80/C6/0F B6 forms using it are refused like the
  reg-side high-byte forms already were.
- 66 48 C7 /0 is mov r64, imm32 sign-extended: REX.W wins over 66h and the
  immediate is four bytes, not two.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


book = load("book_insert_ring_115")
bridge = load("bridge_event_name_codec_115")


class StubMemory:
    def __init__(self):
        self.data = {}

    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr + k, 0) for k in range(count)), "little")

    def write(self, addr, count, value):
        for k, byte in enumerate((value & ((1 << (8 * count)) - 1)).to_bytes(count, "little")):
            self.data[addr + k] = byte

    def bytes_at(self, addr, count):
        return bytes(self.data.get(addr + k, 0) for k in range(count))


def book_machine(code, regs=None, xmm=None):
    machine = book.Machine.__new__(book.Machine)
    machine.regs = [0] * 16
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.xmm = [0] * 16
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    machine.memory = StubMemory()
    row = book.decode(lambda va, count: bytes(code).ljust(16, b"\x90")[:count], 0x1000)
    return machine, row


class BookShiftZeroCount(unittest.TestCase):
    def test_shl_eax_imm0_preserves_upper_half_and_flags(self):
        machine, row = book_machine(bytes.fromhex("c1e000"), {book.RAX: 0x1_00000001})
        machine.cf = machine.zf = True
        machine.step(row)
        self.assertEqual(machine.regs[book.RAX], 0x1_00000001)
        self.assertTrue(machine.cf and machine.zf)

    def test_shr_eax_cl_masked_to_zero_preserves_upper_half(self):
        # D3 E8 = shr eax, cl; CL=32 masks to 0 at 32-bit width.
        machine, row = book_machine(bytes.fromhex("d3e8"),
                                    {book.RAX: 0x2_80000000, book.RCX: 32})
        machine.step(row)
        self.assertEqual(machine.regs[book.RAX], 0x2_80000000)

    def test_shl_eax_1_still_zero_extends(self):
        machine, row = book_machine(bytes.fromhex("c1e001"), {book.RAX: 0x1_00000001})
        machine.step(row)
        self.assertEqual(machine.regs[book.RAX], 2)


class BookVectorPrefixes(unittest.TestCase):
    def test_movss_load_memory_zeroes_upper_and_reads_dword(self):
        machine, row = book_machine(bytes.fromhex("f30f1000"), {book.RAX: 0x2000},
                                    {0: (1 << 128) - 1})
        machine.memory.write(0x2000, 8, 0x1122334455667788)
        machine.step(row)
        self.assertEqual(machine.xmm[0], 0x55667788)

    def test_movss_register_preserves_upper_96(self):
        machine, row = book_machine(bytes.fromhex("f30f10c1"), {},
                                    {0: 0xAAAA << 96, 1: 0x12345678})
        machine.step(row)
        self.assertEqual(machine.xmm[0], (0xAAAA << 96) | 0x12345678)

    def test_movaps_unaligned_rejected_aligned_ok(self):
        machine, row = book_machine(bytes.fromhex("0f2800"), {book.RAX: 0x2001})
        with self.assertRaises(book.Halt):
            machine.step(row)
        machine, row = book_machine(bytes.fromhex("0f2800"), {book.RAX: 0x2000})
        machine.memory.write(0x2000, 16, 0x0123456789ABCDEFFEDCBA9876543210)
        machine.step(row)
        self.assertEqual(machine.xmm[0], 0x0123456789ABCDEFFEDCBA9876543210)

    def test_movups_and_movdqu_unaligned_ok_movdqa_not(self):
        for code in ("0f1000", "f30f6f00"):
            machine, row = book_machine(bytes.fromhex(code), {book.RAX: 0x2001})
            machine.memory.write(0x2001, 16, 7)
            machine.step(row)
            self.assertEqual(machine.xmm[0], 7)
        machine, row = book_machine(bytes.fromhex("660f6f00"), {book.RAX: 0x2001})
        with self.assertRaises(book.Halt):
            machine.step(row)

    def test_bare_movq_and_f2_movaps_refused(self):
        for code in ("0f6f00", "f20f2800", "f30f2800", "f20f6f00"):
            with self.assertRaises(book.EvidenceError):
                book_machine(bytes.fromhex(code), {book.RAX: 0x2000})


class StubImage:
    def __init__(self, code):
        self.code = bytes(code)
        self.cache = {}

    def read(self, va, count):
        start = va - 0x1000
        return self.code[start:start + count].ljust(count, b"\x90")


class BridgeHighByteAndC7(unittest.TestCase):
    def test_high_byte_rm_refused_without_rex(self):
        # 88 C4 mov ah,al ; 80 C4 01 add ah,1 ; C6 C4 01 mov ah,1 ;
        # 0F B6 C4 movzx eax,ah -- none may run as SPL.
        for code in ("88c4", "80c401", "c6c401", "0fb6c4"):
            with self.assertRaises(bridge.Reject):
                bridge.decode(StubImage(bytes.fromhex(code)), 0x1000)

    def test_rex_byte_registers_still_decode(self):
        for code in ("4088c4", "88c0", "0fb6c0"):
            ins = bridge.decode(StubImage(bytes.fromhex(code)), 0x1000)
            self.assertIsNotNone(ins.op)

    def test_c7_66_rexw_imm32_length_and_value(self):
        ins = bridge.decode(StubImage(bytes.fromhex("6648c7c0ffffffff")), 0x1000)
        self.assertEqual(ins.length, 8)
        self.assertEqual(ins.imm, (1 << 64) - 1)
        self.assertEqual(ins.size, 8)

    def test_c7_66_only_imm16_control(self):
        ins = bridge.decode(StubImage(bytes.fromhex("66c7c0ffff")), 0x1000)
        self.assertEqual(ins.length, 5)
        self.assertEqual(ins.imm, 0xFFFF)
        self.assertEqual(ins.size, 2)

    def test_c7_66_rexw_runs_as_mov_rax_minus_one(self):
        image = StubImage(bytes.fromhex("6648c7c0ffffffffc3"))
        machine = bridge.Machine(image, {})
        machine.run(0x1000)
        self.assertEqual(machine.regs[0], (1 << 64) - 1)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Stack operand-size push/pop forms in the fmt-template and LZ4 decoders.

66 selects a 16-bit stack operand in long mode (REX.W wins over 66);
there is no 32-bit stack form. Both decoders ignored that: 66 50/66 58
moved rsp by 8, 66 68 read an imm32 instead of an imm16, the fmt
decoder read only 4 bytes for FF /6 push r/m64, and 8F pop r/m did
not decode at all. Push rsp also stored the decremented rsp in the
fmt machine, and pop rsp left rsp at old rsp + 8 there.
"""
import sys
import types
import unittest
from pathlib import Path

MASK = (1 << 64) - 1


class StubMachine:
    """The evm_amount_scale Machine surface the fmt handlers use."""

    def __init__(self, *args):
        self.regs = [0] * 16
        self.known = [MASK] * 16
        self.mem = {}
        self.pc = 0

    def ea(self, op):
        _, _, base, index, scale, disp = op
        val = disp
        if base is not None:
            val += self.regs[base]
        if index is not None:
            val += self.regs[index] * scale
        return val & MASK

    def load(self, ea, size):
        return int.from_bytes(bytes(self.mem.get(ea + i, 0) for i in range(size)), 'little')

    def store(self, ea, size, val):
        for i in range(size):
            self.mem[ea + i] = (val >> (8 * i)) & 0xFF

    def i_push(self, ops):
        idx = ops[0][1]
        self.regs[4] -= 8
        self.store(self.regs[4], 8, self.regs[idx])

    def i_pop(self, ops):
        idx = ops[0][1]
        self.regs[idx] = self.load(self.regs[4], 8)
        self.known[idx] = MASK
        self.regs[4] += 8

    def rd(self, op):
        if op[0] == 'r':
            if self.known[op[1]] & ((1 << (8 * op[2])) - 1) != (1 << (8 * op[2])) - 1:
                raise eng.Unmodelled('read of unset register')
            return self.regs[op[1]] & ((1 << (8 * op[2])) - 1)
        if op[0] == 'i':
            return op[1]
        if op[0] == 'm':
            return self.load(self.ea(op), op[1])
        return self.load(op[2], op[1])

    def wr(self, op, val):
        if op[0] == 'r':
            size = op[2]
            if size >= 4:
                self.regs[op[1]] = val & (MASK if size == 8 else 0xFFFFFFFF)
            else:
                mask = (1 << (8 * size)) - 1
                self.regs[op[1]] = (self.regs[op[1]] & ~mask) | (val & mask)
        elif op[0] == 'm':
            self.store(self.ea(op), op[1], val)
        else:
            self.store(op[2], op[1], val)


eng = types.ModuleType('evm_amount_scale')
eng.MASK = MASK
eng.RAM_BASE = 0x100000000
eng.Machine = StubMachine
eng.Unmodelled = type('Unmodelled', (Exception,), {})
sys.modules['evm_amount_scale'] = eng
fde = types.ModuleType('fde_extents')
fde.eh_frame_records = lambda data: ([], [])
sys.modules['fde_extents'] = fde
sys.modules['elf_index'] = types.ModuleType('elf_index')

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import transport_fmt_template_115 as fmt  # noqa: E402
import transport_lz4_stream_api_115 as lz4  # noqa: E402

BASE = 0x1000
RSP = 0x8000
QWORD = 0x1122334455667788


def fmt_decode(code):
    return fmt.Decoder(code, BASE).decode(0)


def fmt_machine():
    m = fmt.Machine()
    m.regs[4] = RSP
    return m


class FmtStackForms(unittest.TestCase):
    def test_push_pop_reg_16_and_64(self):
        va, mn, ops, nxt = fmt_decode(b'\x66\x50')
        self.assertEqual((mn, ops, nxt), ('push', [('r', 0, 2)], BASE + 2))
        m = fmt_machine()
        m.regs[0] = QWORD
        m.i_push(ops)
        self.assertEqual(m.regs[4], RSP - 2)
        self.assertEqual(m.load(RSP - 2, 2), 0x7788)

        va, mn, ops, nxt = fmt_decode(b'\x50')
        self.assertEqual((mn, ops, nxt), ('push', [('r', 0, 8)], BASE + 1))
        m = fmt_machine()
        m.regs[0] = QWORD
        m.i_push(ops)
        self.assertEqual((m.regs[4], m.load(RSP - 8, 8)), (RSP - 8, QWORD))

        # REX.W wins over 66.
        va, mn, ops, nxt = fmt_decode(b'\x66\x48\x50')
        self.assertEqual((ops, nxt), ([('r', 0, 8)], BASE + 3))

        va, mn, ops, nxt = fmt_decode(b'\x66\x58')
        self.assertEqual((mn, ops), ('pop', [('r', 0, 2)]))
        m = fmt_machine()
        m.regs[0] = QWORD
        m.store(RSP, 2, 0xBEEF)
        m.i_pop(ops)
        self.assertEqual(m.regs[4], RSP + 2)
        self.assertEqual(m.regs[0], 0x112233445566BEEF)

    def test_push_pop_unset_rbp(self):
        # push rbp at a body entry: rbp is not set yet, and the
        # base handler stores it as unknown bytes rather than
        # raising the Unmodelled rd() would.
        va, mn, ops, nxt = fmt_decode(b'\x55')
        m = fmt_machine()
        m.known[5] = 0
        m.i_push(ops)
        self.assertEqual(m.regs[4], RSP - 8)
        va, mn, ops, nxt = fmt_decode(b'\x5d')
        m.store(RSP - 8, 8, QWORD)
        m.i_pop(ops)
        self.assertEqual((m.regs[4], m.regs[5]), (RSP, QWORD))

    def test_push_imm16_length(self):
        va, mn, ops, nxt = fmt_decode(b'\x66\x68\x34\x12\x90')
        self.assertEqual((mn, nxt), ('push', BASE + 4))
        m = fmt_machine()
        m.i_push(ops)
        self.assertEqual((m.regs[4], m.load(RSP - 2, 2)), (RSP - 2, 0x1234))

        va, mn, ops, nxt = fmt_decode(b'\x68\x78\x56\x34\x12')
        self.assertEqual(nxt, BASE + 5)
        m = fmt_machine()
        m.i_push(ops)
        self.assertEqual((m.regs[4], m.load(RSP - 8, 8)), (RSP - 8, 0x12345678))

        va, mn, ops, nxt = fmt_decode(b'\x66\x6a\x80')
        m = fmt_machine()
        m.i_push(ops)
        self.assertEqual((m.regs[4], m.load(RSP - 2, 2)), (RSP - 2, 0xFF80))

    def test_push_rm_qword_and_rsp(self):
        va, mn, ops, nxt = fmt_decode(b'\xff\x30')  # push qword [rax]
        self.assertEqual(ops, [('m', 8, 0, None, 1, 0)])
        m = fmt_machine()
        m.regs[0] = 0x9000
        m.store(0x9000, 8, QWORD)
        m.i_push(ops)
        self.assertEqual(m.load(RSP - 8, 8), QWORD)

        va, mn, ops, nxt = fmt_decode(b'\xff\xf0')  # push rax
        self.assertEqual(ops, [('r', 0, 8)])
        va, mn, ops, nxt = fmt_decode(b'\x66\xff\x30')  # push word [rax]
        self.assertEqual(ops, [('m', 2, 0, None, 1, 0)])

        va, mn, ops, nxt = fmt_decode(b'\x54')  # push rsp: the old rsp
        m = fmt_machine()
        m.i_push(ops)
        self.assertEqual(m.load(RSP - 8, 8), RSP)

    def test_pop_rm_and_rsp(self):
        va, mn, ops, nxt = fmt_decode(b'\x8f\x00')  # pop qword [rax]
        self.assertEqual((mn, ops), ('pop', [('m', 8, 0, None, 1, 0)]))
        m = fmt_machine()
        m.regs[0] = 0x9000
        m.store(RSP, 8, QWORD)
        m.i_pop(ops)
        self.assertEqual((m.regs[4], m.load(0x9000, 8)), (RSP + 8, QWORD))

        va, mn, ops, nxt = fmt_decode(b'\x66\x8f\x00')
        self.assertEqual(ops, [('m', 2, 0, None, 1, 0)])

        va, mn, ops, nxt = fmt_decode(b'\x5c')  # pop rsp
        m = fmt_machine()
        m.store(RSP, 8, 0xABC000)
        m.i_pop(ops)
        self.assertEqual(m.regs[4], 0xABC000)

        with self.assertRaises(ValueError):
            fmt_decode(b'\x8f\xc8')  # 8F /1 is not pop


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.patches = {}
        self.cache = {}

    def byte(self, va):
        return self.code[va - BASE]

    def window(self, va, n=16):
        return self.code[va - BASE:va - BASE + n]


def lz4_decode(code):
    return lz4.decode_uncached(FakeImage(code), BASE)


def lz4_machine():
    m = lz4.Machine(FakeImage(b''), 0, 1 << 62)
    m.regs[4] = RSP
    return m


class Lz4StackForms(unittest.TestCase):
    def test_push_pop_reg_16_and_64(self):
        ins = lz4_decode(b'\x66\x50')
        self.assertEqual((ins.op, ins.bits, ins.size), ('push', 16, 2))
        m = lz4_machine()
        m.regs[0] = QWORD
        m.step(ins)
        self.assertEqual((m.regs[4], m.load(RSP - 2, 2)), (RSP - 2, 0x7788))

        ins = lz4_decode(b'\x50')
        self.assertEqual((ins.bits, ins.size), (64, 1))
        m = lz4_machine()
        m.regs[0] = QWORD
        m.step(ins)
        self.assertEqual((m.regs[4], m.load(RSP - 8, 8)), (RSP - 8, QWORD))

        ins = lz4_decode(b'\x66\x48\x50')  # REX.W wins over 66
        self.assertEqual(ins.bits, 64)

        ins = lz4_decode(b'\x66\x58')
        self.assertEqual((ins.op, ins.bits), ('pop', 16))
        m = lz4_machine()
        m.regs[0] = QWORD
        m.store(RSP, 2, 0xBEEF, record=False)
        m.step(ins)
        self.assertEqual((m.regs[4], m.regs[0]), (RSP + 2, 0x112233445566BEEF))

    def test_push_imm16_length(self):
        ins = lz4_decode(b'\x66\x68\x34\x12\x90')
        self.assertEqual((ins.bits, ins.size, ins.imm), (16, 4, 0x1234))
        m = lz4_machine()
        m.step(ins)
        self.assertEqual((m.regs[4], m.load(RSP - 2, 2)), (RSP - 2, 0x1234))

        ins = lz4_decode(b'\x68\x78\x56\x34\x12')
        self.assertEqual((ins.bits, ins.size), (64, 5))
        m = lz4_machine()
        m.step(ins)
        self.assertEqual((m.regs[4], m.load(RSP - 8, 8)), (RSP - 8, 0x12345678))

    def test_push_rm_and_rsp(self):
        ins = lz4_decode(b'\xff\x30')
        self.assertEqual(ins.bits, 64)
        ins = lz4_decode(b'\x66\xff\x30')  # push word [rax]
        self.assertEqual(ins.bits, 16)
        m = lz4_machine()
        m.regs[0] = 0x9000
        m.store(0x9000, 8, QWORD, record=False)
        m.step(ins)
        self.assertEqual((m.regs[4], m.load(RSP - 2, 2)), (RSP - 2, 0x7788))

        ins = lz4_decode(b'\x54')  # push rsp: the old rsp
        m = lz4_machine()
        m.step(ins)
        self.assertEqual(m.load(RSP - 8, 8), RSP)

    def test_pop_rm_and_rsp(self):
        ins = lz4_decode(b'\x8f\x00')  # pop qword [rax]
        self.assertEqual((ins.op, ins.bits), ('pop', 64))
        m = lz4_machine()
        m.regs[0] = 0x9000
        m.store(RSP, 8, QWORD, record=False)
        m.step(ins)
        self.assertEqual((m.regs[4], m.load(0x9000, 8)), (RSP + 8, QWORD))

        ins = lz4_decode(b'\x66\x8f\x00')
        self.assertEqual(ins.bits, 16)

        ins = lz4_decode(b'\x5c')  # pop rsp
        m = lz4_machine()
        m.store(RSP, 8, 0xABC000, record=False)
        m.step(ins)
        self.assertEqual(m.regs[4], 0xABC000)

        with self.assertRaises(lz4.Fault):
            lz4_decode(b'\x8f\xc8')  # 8F /1 is not pop


if __name__ == '__main__':
    unittest.main()

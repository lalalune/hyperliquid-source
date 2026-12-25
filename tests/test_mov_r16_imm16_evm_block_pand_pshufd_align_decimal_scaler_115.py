#!/usr/bin/env python3
"""MOV r16, imm16 write width (evm block header) and PAND/PSHUFD
memory alignment + unknown propagation (decimal amount scaler).

Intel SDM: 66 B8+rw is MOV r16, imm16 -- it writes only the low 16
bits and leaves the upper bits of the destination register
unchanged (only a 32-bit register write zero-extends).  PAND and
PSHUFD with a 128-bit memory operand raise #GP(0) when the operand
is not 16-byte aligned, like the other legacy-SSE forms this
evaluator already guards.  An unknown (unread) source operand must
propagate as an unknown xmm value, as the shared evaluator's own
movups/movdqa handling does, not crash the interpreter.
"""
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_amount_scaler_115 as scaler  # noqa: E402
import evm_block_header_vec_115 as block  # noqa: E402


class _Code:
    def __init__(self, code):
        self._code = code

    def code(self, va, size):
        return (self._code + bytes(16))[:size]


def block_run(code, regs):
    m = block.Machine(_Code(code))
    for r, v in regs.items():
        m.regs[r] = v
    m.step(0x1000)
    return m


class MovR16Imm16Test(unittest.TestCase):
    def test_mov_ax_imm16_preserves_upper_bits(self):
        # 66 b8 34 12  mov ax, 0x1234
        m = block_run(bytes.fromhex("66b83412"), {0: 0x1122334455667788})
        self.assertEqual(m.regs[0], 0x1122334455661234)

    def test_mov_r8w_imm16_preserves_upper_bits(self):
        # 66 41 b8 34 12  mov r8w, 0x1234
        m = block_run(bytes.fromhex("6641b83412"), {8: 0xaabbccddeeff0011})
        self.assertEqual(m.regs[8], 0xaabbccddeeff1234)

    def test_mov_eax_imm32_zero_extends_control(self):
        # b8 34 12 00 00  mov eax, 0x1234
        m = block_run(bytes.fromhex("b834120000"), {0: 0x1122334455667788})
        self.assertEqual(m.regs[0], 0x1234)

    def test_mov_rax_imm64_control(self):
        # 48 b8 88 77 66 55 44 33 22 11  movabs rax, 0x1122334455667788
        m = block_run(bytes.fromhex("48b88877665544332211"), {0: 0})
        self.assertEqual(m.regs[0], 0x1122334455667788)


def scaler_machine(modrm, rax=0x1000, mem=None, xmm=None):
    """A scaler Machine over a fake image whose only byte that
    matters is the ModRM at offset 0 (plus a PSHUFD imm8 at 3)."""
    data = bytes([modrm, 0, 0, 0x1b]) + bytes(12)
    image = types.SimpleNamespace(data=data, read_only=lambda va: None)
    m = scaler.Machine.__new__(scaler.Machine)
    m.image = image
    m.regs = [0] * 16
    m.known = [(1 << 64) - 1] * 16
    m.mem = dict(mem or {})
    m.xmm = [None] * 16
    for i, v in (xmm or {}).items():
        m.xmm[i] = v
    m.flags = [None] * 4
    m.pc = 0
    m.regs[0] = rax
    insn = types.SimpleNamespace(modrm=0, wide16=True, rex=0, rep=0,
                                 off=0, size=4, va=0x1000)
    return m, insn


class PandPshufdTest(unittest.TestCase):
    def test_pand_unaligned_memory_faults(self):
        # 66 0f db 00  pand xmm0, [rax] ; rax = 0x1001
        mem = {0x1001 + i: 0xff for i in range(16)}
        m, insn = scaler_machine(0x00, rax=0x1001, mem=mem,
                                 xmm={0: bytes([0x0f] * 16)})
        with self.assertRaises(scaler.cpu.ToolError):
            m.two_byte(insn, (0x0f, 0xdb), 16, 0, 0x1000)

    def test_pshufd_unaligned_memory_faults(self):
        # 66 0f 70 00 1b  pshufd xmm0, [rax], 0x1b ; rax = 0x1001
        mem = {0x1001 + i: i for i in range(16)}
        m, insn = scaler_machine(0x00, rax=0x1001, mem=mem)
        with self.assertRaises(scaler.cpu.ToolError):
            m.two_byte(insn, (0x0f, 0x70), 16, 0, 0x1000)

    def test_pand_aligned_memory_control(self):
        mem = {0x1000 + i: 0xf0 for i in range(16)}
        m, insn = scaler_machine(0x00, rax=0x1000, mem=mem,
                                 xmm={0: bytes([0x3c] * 16)})
        m.two_byte(insn, (0x0f, 0xdb), 16, 0, 0x1000)
        self.assertEqual(m.xmm[0], bytes([0x30] * 16))

    def test_pshufd_aligned_memory_control(self):
        src = struct.pack("<4I", 10, 20, 30, 40)
        mem = {0x1000 + i: b for i, b in enumerate(src)}
        m, insn = scaler_machine(0x00, rax=0x1000, mem=mem)
        m.two_byte(insn, (0x0f, 0x70), 16, 0, 0x1000)
        self.assertEqual(m.xmm[0], struct.pack("<4I", 40, 30, 20, 10))

    def test_pand_unknown_memory_propagates(self):
        # Aligned but never written: the source is unknown, so the
        # destination becomes unknown instead of crashing.
        m, insn = scaler_machine(0x00, rax=0x1000,
                                 xmm={0: bytes([0x0f] * 16)})
        m.two_byte(insn, (0x0f, 0xdb), 16, 0, 0x1000)
        self.assertIsNone(m.xmm[0])

    def test_pand_unknown_register_propagates(self):
        # 66 0f db c1  pand xmm0, xmm1 ; xmm1 unknown
        m, insn = scaler_machine(0xc1, xmm={0: bytes([0x0f] * 16)})
        m.two_byte(insn, (0x0f, 0xdb), 16, 0, 0x1000)
        self.assertIsNone(m.xmm[0])

    def test_movd_unknown_xmm_propagates(self):
        # 66 0f 7e c1  movd ecx, xmm0 ; xmm0 unknown
        m, insn = scaler_machine(0xc1)
        m.regs[1] = 0xdeadbeef
        m.two_byte(insn, (0x0f, 0x7e), 16, 0, 0x1000)
        self.assertIsNone(m.get(1, 32))


if __name__ == "__main__":
    unittest.main()

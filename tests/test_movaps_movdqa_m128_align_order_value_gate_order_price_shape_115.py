#!/usr/bin/env python3
"""Aligned-SSE m128 operands in the order value-gate / price-shape tools (#115).

MOVAPS occurs in the named bodies of both tools (order_value_gate_115 gate
body 0x22e5c90: 0f 28 44 24 40 movaps at 0x22e5dc5; order_price_shape_115
function 0x5a21510: 0f 29 84 24 c0 00 00 00 movaps at 0x5a215cf). The m128
form of MOVAPS/MOVAPD (0F/66 0F 28/29) and MOVDQA (66 0F 6F/7F) requires a
16-byte aligned operand (#GP otherwise); both interpreters merged every
0F 10/11, 0F 28/29 and 0F 6F/7F form into one unaligned move and silently
copied a misaligned m128 operand.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import order_price_shape_115 as shape  # noqa: E402
import order_value_gate_115 as gate  # noqa: E402

HEAP = 0x600000000
VALUE = int.from_bytes(bytes(range(16)), "little")
OTHER = int.from_bytes(bytes(range(16, 32)), "little")
ALIGNED_FORMS = ("0f2800", "0f2900", "660f2800",
                 "660f2900", "660f6f00", "660f7f00")
UNALIGNED_FORMS = ("0f1000", "660f1000", "f30f6f00")


def run_shape(code, rax=HEAP):
    machine = shape.Machine(None)
    machine.regs[shape.RAX] = rax
    machine.xmm[0] = OTHER
    machine.memory.put_bytes(HEAP, bytes(range(64)))
    row = shape.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class _Image:
    def __init__(self, data):
        self.data = data


def run_gate(code, rax=HEAP):
    data = code.ljust(16, b"\x90")
    machine = gate.Machine(_Image(data), 0, 1)
    machine.regs[gate.RAX] = gate.const(rax)
    machine.xmm[0] = list(range(16, 32))
    for i in range(64):
        machine.mem[HEAP + i] = i
    insn = gate.decode(data, 0, 0x1000)
    machine.two_byte(insn, insn.key, 64, 0, 0x1000)
    return machine


class MovapsMovdqaM128Align(unittest.TestCase):
    def test_register_form_shape(self):
        m = run_shape(bytes.fromhex("0f28c1"))
        m.xmm[1] = VALUE
        m.step(shape.decode(
            lambda va, n: bytes.fromhex("0f28c1").ljust(16, b"\x90")[:n],
            0x1000))
        self.assertEqual(m.xmm[0], VALUE)

    def test_aligned_memory_load_and_store_both(self):
        m = run_shape(bytes.fromhex("0f2800"))
        self.assertEqual(m.xmm[0], VALUE)
        m = run_shape(bytes.fromhex("660f7f00"))
        self.assertEqual(m.memory.bytes_at(HEAP, 16),
                         OTHER.to_bytes(16, "little"))
        m = run_gate(bytes.fromhex("0f2800"))
        self.assertEqual(m.xmm[0], list(range(16)))
        m = run_gate(bytes.fromhex("660f7f00"))
        self.assertEqual([m.mem[HEAP + i] for i in range(16)],
                         list(range(16, 32)))

    def test_unaligned_aligned_forms_refused_both(self):
        for code in ALIGNED_FORMS:
            for off in (1, 8, 15):
                with self.assertRaises(shape.Halt, msg=("shape", code, off)):
                    run_shape(bytes.fromhex(code), rax=HEAP + off)
                with self.assertRaises(gate.ToolError,
                                       msg=("gate", code, off)):
                    run_gate(bytes.fromhex(code), rax=HEAP + off)

    def test_unaligned_unaligned_forms_still_copy_both(self):
        for code in UNALIGNED_FORMS:
            m = run_shape(bytes.fromhex(code), rax=HEAP + 1)
            self.assertEqual(m.xmm[0],
                             int.from_bytes(bytes(range(1, 17)), "little"))
            m = run_gate(bytes.fromhex(code), rax=HEAP + 1)
            self.assertEqual(m.xmm[0], list(range(1, 17)))


if __name__ == "__main__":
    unittest.main()

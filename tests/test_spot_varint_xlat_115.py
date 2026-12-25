#!/usr/bin/env python3
"""XLAT (D7) in the spot-deploy-charge and varint-size-state interpreters.

Both tools run on the shared decimal_scaled_u64 evaluator, whose decoder
has no D7 arm: a table lookup `xlat` raised "unknown opcode 0xd7" even
though the sibling byte loads (MOVZX 0F B6, MOV r8, m8) are modelled.
XLAT sets AL = byte [RBX + AL] (EBX with the 67h address-size prefix),
preserves the rest of RAX and all flags, and leaves AL unknown when the
base, index or memory byte is unknown.  F0/F2/F3-prefixed forms are not
XLAT and stay refused.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as cpu  # noqa: E402
import spot_deploy_charge_115 as spot  # noqa: E402
import varint_size_state_115 as varint  # noqa: E402

CODE = 0x1000
PRESET = 0x1122334455667703  # AL = 3 is the table index


class Image:
    def __init__(self, code):
        self.data = bytes(code) + b"\x90" * 32
        self.text_va = CODE
        self.text_off = 0
        self.text_size = len(self.data)
        self.cache = {}

    def file_offset(self, va):
        return va - CODE

    def fetch(self, va):
        return cpu.decode(self.data, va - CODE, va)

    def read_only(self, va):
        return None


def run(module, code, table_byte=0xAB, rbx=None, known_rax=None):
    m = module.Machine.__new__(module.Machine)
    m.image = Image(code)
    m.regs = [0] * 16
    m.known = [cpu.U64] * 16
    m.mem = {}
    m.xmm = [None] * 16
    m.flags = [True, False, True, False, True]
    m.pc = CODE
    m.seen = set()
    m.steps = 0
    m.notes = 0
    if module is varint:
        m.counter = varint.COUNTER
    table = module.OUT
    if table_byte is not None:
        m.mem[table + 3] = table_byte
        m.mem[table] = 0x7F
    m.regs[cpu.RAX] = PRESET
    if known_rax is not None:
        m.known[cpu.RAX] = known_rax
    m.regs[cpu.RBX] = table if rbx is None else rbx
    m.step()
    return m


class XlatTest(unittest.TestCase):
    def test_basic_and_prefix_forms(self):
        for module in (spot, varint):
            with self.subTest(module=module.__name__):
                m = run(module, bytes.fromhex("d7"))
                self.assertEqual(m.regs[cpu.RAX], (PRESET & ~0xFF) | 0xAB)
                self.assertEqual(m.known[cpu.RAX], cpu.U64)
                self.assertEqual(m.flags, [True, False, True, False, True])
                self.assertEqual(m.pc, CODE + 1)
                # 66h and REX prefixes do not change XLAT semantics.
                for code in ("66d7", "48d7", "3ed7"):
                    m = run(module, bytes.fromhex(code))
                    self.assertEqual(m.regs[cpu.RAX] & 0xFF, 0xAB)
                    self.assertEqual(m.pc, CODE + 2)
                # 67h: the base is EBX, zero-extended.
                m = run(module, bytes.fromhex("67d7"),
                        rbx=module.OUT | (1 << 32))
                self.assertEqual(m.regs[cpu.RAX] & 0xFF, 0xAB)
                self.assertEqual(m.pc, CODE + 2)

    def test_unknown_inputs_leave_al_unknown(self):
        for module in (spot, varint):
            with self.subTest(module=module.__name__):
                # Unknown memory byte.
                m = run(module, bytes.fromhex("d7"), table_byte=None)
                self.assertEqual(m.known[cpu.RAX] & 0xFF, 0)
                self.assertEqual(m.known[cpu.RAX] >> 8, cpu.U64 >> 8)
                # Unknown index byte: no load is attempted.
                m = run(module, bytes.fromhex("d7"),
                        known_rax=cpu.U64 & ~0xFF)
                self.assertEqual(m.known[cpu.RAX] & 0xFF, 0)

    def test_refusals_and_movzx_control(self):
        for module in (spot, varint):
            with self.subTest(module=module.__name__):
                for code in ("f3d7", "f2d7", "f0d7"):
                    with self.assertRaises(cpu.ToolError):
                        run(module, bytes.fromhex(code))
                # Sibling MOVZX eax, byte [rbx] still decodes.
                m = run(module, bytes.fromhex("0fb603"))
                self.assertEqual(m.regs[cpu.RAX], 0x7F)


if __name__ == "__main__":
    unittest.main()

"""66h PUSH/POP r16 stack width for the oi-price-gate / oi-cap-predicate pair.

Real x86-64 encodings, run through each tool's own decoder/interpreter:
- 66 50        push ax    (2-byte slot, low 16 bits only)
- 66 5b        pop bx     (16-bit pop preserves the upper bits)
- 66 41 51     push r9w
- 66 48 50     push rax   (REX.W wins over 66h: 8-byte slot)
- 50 / 58      push/pop rax controls
- 54 / 5c      push rsp stores the pre-decrement value;
               pop rsp leaves the popped value, not popped+8
- 66 54 / 66 5c push/pop sp at 16-bit width
"""
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))

import oi_cap_predicate_115  # noqa: E402
import oi_price_gate_115  # noqa: E402

MODULES = (oi_price_gate_115, oi_cap_predicate_115)
RAX, RCX, RDX, RBX, RSP = range(5)


def decode(module, code):
    data = bytes.fromhex(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


def machine(module):
    m = module.Machine(object())
    m.regs[RSP] = module.STACK_TOP - 0x100
    return m


class PushPopR16Tests(unittest.TestCase):
    def test_decode_widths(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                row = decode(module, "6650")
                self.assertEqual((row.op, row.width, row.size), ("push", 2, 2))
                row = decode(module, "6658")
                self.assertEqual((row.op, row.width, row.size), ("pop", 2, 2))
                row = decode(module, "664151")
                self.assertEqual((row.op, row.width, row.a), ("push", 2, ("r", 9)))
                row = decode(module, "664850")
                self.assertEqual((row.op, row.width, row.size), ("push", 8, 3))
                row = decode(module, "50")
                self.assertEqual((row.op, row.width), ("push", 8))

    def test_push_ax_moves_two_bytes(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                m = machine(module)
                top = m.regs[RSP]
                m.regs[RAX] = 0x1122334455667788
                m.step(decode(module, "6650"))
                self.assertEqual(m.regs[RSP], top - 2)
                self.assertEqual(m.memory.read(m.regs[RSP], 2), 0x7788)
                # Bytes above the 2-byte slot keep the stack mark.
                self.assertEqual(m.memory.read(m.regs[RSP] + 2, 6),
                                 0xA5A5A5A5A5A5)

    def test_pop_bx_preserves_upper_bits(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                m = machine(module)
                top = m.regs[RSP]
                m.memory.write(top, 2, 0xBEEF)
                m.regs[RBX] = 0xAABBCCDDEEFF1234
                m.step(decode(module, "665b"))
                self.assertEqual(m.regs[RBX], 0xAABBCCDDEEFFBEEF)
                self.assertEqual(m.regs[RSP], top + 2)

    def test_rex_w_wins_over_opsize(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                m = machine(module)
                top = m.regs[RSP]
                m.regs[RAX] = 0x1122334455667788
                m.step(decode(module, "664850"))
                self.assertEqual(m.regs[RSP], top - 8)
                self.assertEqual(m.memory.read(m.regs[RSP], 8),
                                 0x1122334455667788)

    def test_push_pop_rax_control(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                m = machine(module)
                top = m.regs[RSP]
                m.regs[RAX] = 0x1122334455667788
                m.step(decode(module, "50"))
                self.assertEqual(m.regs[RSP], top - 8)
                m.regs[RAX] = 0
                m.step(decode(module, "58"))
                self.assertEqual(m.regs[RAX], 0x1122334455667788)
                self.assertEqual(m.regs[RSP], top)

    def test_push_pop_rsp(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                m = machine(module)
                top = m.regs[RSP]
                m.step(decode(module, "54"))
                self.assertEqual(m.memory.read(m.regs[RSP], 8), top)
                m.memory.write(m.regs[RSP], 8, 0x7FE000000)
                m.step(decode(module, "5c"))
                self.assertEqual(m.regs[RSP], 0x7FE000000)

    def test_push_pop_sp_16bit(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                m = machine(module)
                top = m.regs[RSP]
                m.step(decode(module, "6654"))
                self.assertEqual(m.regs[RSP], top - 2)
                self.assertEqual(m.memory.read(m.regs[RSP], 2), top & 0xFFFF)
                m = machine(module)
                m.memory.write(m.regs[RSP], 2, 0x1234)
                m.step(decode(module, "665c"))
                self.assertEqual(m.regs[RSP], (top & ~0xFFFF) | 0x1234)


if __name__ == "__main__":
    unittest.main()

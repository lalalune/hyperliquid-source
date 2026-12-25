import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64  # noqa: E402
import order_value_gate_115  # noqa: E402


class StubImage:
    """Minimal image: raw bytes plus each module's own length decoder."""

    def __init__(self, module, raw):
        self.module = module
        self.data = bytes(raw) + bytes(16)

    def fetch(self, va):
        return self.module.decode(self.data, va, va)


def decimal_machine(raw, rax=0, rbx=0):
    machine = decimal_scaled_u64.Machine(StubImage(decimal_scaled_u64, raw))
    machine.set_reg(decimal_scaled_u64.RAX, rax)
    machine.set_reg(decimal_scaled_u64.RBX, rbx)
    machine.step()
    return machine


def order_machine(raw, rax=0, rbx=0):
    machine = order_value_gate_115.Machine(
        StubImage(order_value_gate_115, raw), 0, 1)
    machine.regs[order_value_gate_115.RAX] = order_value_gate_115.const(rax)
    machine.regs[order_value_gate_115.RBX] = order_value_gate_115.const(rbx)
    machine.step()
    return machine


class Imm16DecimalTests(unittest.TestCase):
    def test_imul_imm16_with_opsize_prefix(self):
        # imul ax, bx, 0x1234 with bx=2; upper bits of rax preserved.
        machine = decimal_machine([0x66, 0x69, 0xC3, 0x34, 0x12],
                                  rax=0xAAAAAAAAAAAAAAAA, rbx=2)
        self.assertEqual(machine.regs[decimal_scaled_u64.RAX],
                         0xAAAAAAAAAAAA2468)

    def test_test_imm16_with_opsize_prefix(self):
        # test bx, 0x8000 with bx=0x00C3: result zero, ZF set.
        machine = decimal_machine([0x66, 0xF7, 0xC3, 0x00, 0x80], rbx=0x00C3)
        self.assertEqual(machine.flags[:4], [False, True, False, False])

    def test_test_ax_imm16_with_opsize_prefix(self):
        # test ax, 0x0001 with ax=1: result nonzero, ZF clear.
        machine = decimal_machine([0x66, 0xA9, 0x01, 0x00], rax=1)
        self.assertEqual(machine.flags[:4], [False, False, False, False])

    def test_imm32_control_unchanged(self):
        machine = decimal_machine([0x69, 0xC3, 0x78, 0x56, 0x34, 0x12], rbx=1)
        self.assertEqual(machine.regs[decimal_scaled_u64.RAX], 0x12345678)


class Imm16OrderValueTests(unittest.TestCase):
    def test_imul_imm16_with_opsize_prefix(self):
        machine = order_machine([0x66, 0x69, 0xC3, 0x34, 0x12],
                                rax=0xAAAAAAAAAAAAAAAA, rbx=2)
        self.assertEqual(machine.regs[order_value_gate_115.RAX].v,
                         0xAAAAAAAAAAAA2468)

    def test_test_imm16_with_opsize_prefix(self):
        machine = order_machine([0x66, 0xF7, 0xC3, 0x00, 0x80], rbx=0x00C3)
        self.assertEqual(machine.flags[:4], [False, True, False, False])

    def test_add_ax_imm16_with_opsize_prefix(self):
        # add ax, 0x1234 with ax=0xAAAA; upper bits of rax preserved.
        machine = order_machine([0x66, 0x05, 0x34, 0x12],
                                rax=0xAAAAAAAAAAAAAAAA)
        self.assertEqual(machine.regs[order_value_gate_115.RAX].v,
                         0xAAAAAAAAAAAABCDE)

    def test_imm32_control_unchanged(self):
        machine = order_machine([0x05, 0x78, 0x56, 0x34, 0x12], rax=0)
        self.assertEqual(machine.regs[order_value_gate_115.RAX].v, 0x12345678)


if __name__ == "__main__":
    unittest.main()

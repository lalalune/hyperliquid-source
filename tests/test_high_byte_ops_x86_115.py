import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def decode(code):
    data = bytes(code) + b"\x90" * 16
    return x86_115.decode(lambda va, n: data[:n], 0x1000)


def run(code, rax=0, rbx=0, rcx=0):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RAX] = rax
    machine.regs[x86_115.RBX] = rbx
    machine.regs[x86_115.RCX] = rcx
    machine.step(decode(code))
    return machine


class HighByteOpsTests(unittest.TestCase):
    def test_add_ah_al(self):
        # 00 E0 = add al, ah
        machine = run([0x00, 0xE0], rax=0x1234)
        self.assertEqual(machine.regs[x86_115.RAX], 0x1246)

    def test_inc_ah(self):
        # FE C4 = inc ah
        machine = run([0xFE, 0xC4], rax=0x12FF)
        self.assertEqual(machine.regs[x86_115.RAX], 0x13FF)

    def test_setcc_ah(self):
        # 0F 94 C4 = sete ah, with ZF set by a preceding cmp al, al
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RAX] = 0x1234
        machine.step(decode([0x38, 0xC0]))  # cmp al, al
        machine.step(decode([0x0F, 0x94, 0xC4]))
        self.assertEqual(machine.regs[x86_115.RAX], 0x0134)

    def test_movsx_eax_ah(self):
        # 0F BE C4 = movsx eax, ah
        machine = run([0x0F, 0xBE, 0xC4], rax=0x80FF)
        self.assertEqual(machine.regs[x86_115.RAX], 0xFFFFFF80)

    def test_movzx_eax_ah(self):
        # 0F B6 C4 = movzx eax, ah
        machine = run([0x0F, 0xB6, 0xC4], rax=0x80FF)
        self.assertEqual(machine.regs[x86_115.RAX], 0x80)

    def test_rex_byte_registers_are_not_high_bytes(self):
        # 40 00 E0 = add al, spl (REX present: reg 4 is SPL, not AH)
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RAX] = 0x1201
        machine.regs[x86_115.RSP] = 0x02
        machine.step(decode([0x40, 0x00, 0xE0]))
        self.assertEqual(machine.regs[x86_115.RAX], 0x1203)


if __name__ == "__main__":
    unittest.main()

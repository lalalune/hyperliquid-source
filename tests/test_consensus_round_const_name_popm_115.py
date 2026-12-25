#!/usr/bin/env python3
"""POP r/m (8F /0) in the #115 interpreters.

Neither consensus_round_floor_115 nor const_name_flow_115 decoded the
group-1A POP r/m form, although both model POP r64 (58+rd), PUSH and
general r/m64 memory operands: `8f 03` (pop qword [rbx]) raised as an
undecodable opcode.  The stack slot is read and RSP advanced before
the destination address is computed, so `pop [rsp]` stores at the
incremented RSP and `pop rsp` takes the popped value; 66h makes it a
2-byte pop that advances RSP by 2 and preserves neighbouring bytes.
The /1-/7 group encodings and F2h/F3h prefixes still fail closed.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _stub = types.ModuleType(_name)
    _stub.sections = lambda blob: []
    _stub.eh_frame_records = lambda blob: []
    sys.modules.setdefault(_name, _stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("consensus_round_floor_115"), load("const_name_flow_115")]
CODE = 0x1000
VALUE = 0x1122334455667788
PRESET = 0xAABBCCDDEEFF0011


class FakeImage:
    def __init__(self, module):
        self.module = module
        self.blob = b"\x90" * 64

    def offset(self, va):
        if not CODE <= va < CODE + len(self.blob):
            raise self.module.EvidenceError("outside fake image")
        return va - CODE


class PopmTest(unittest.TestCase):
    def machine(self, module):
        machine = module.Machine(FakeImage(module))
        machine.regs[module.RSP] = module.STACK_TOP - 0x100
        machine.memory.write(machine.regs[module.RSP], 8, VALUE)
        machine.regs[module.RBX] = module.HEAP_BASE + 0x40
        machine.memory.write(module.HEAP_BASE + 0x40, 8, PRESET)
        machine.cf = machine.zf = True
        return machine

    def step(self, module, machine, code):
        data = bytes(code) + b"\x90" * 16
        row = module.decode(lambda va, n: data[va - CODE:va - CODE + n], CODE)
        machine.step(row)
        return row

    def test_pop_to_memory(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                machine = self.machine(module)
                row = self.step(module, machine, [0x8F, 0x03])  # pop qword [rbx]
                self.assertEqual(row.size, 2)
                self.assertEqual(machine.memory.read(module.HEAP_BASE + 0x40, 8), VALUE)
                self.assertEqual(machine.regs[module.RSP], module.STACK_TOP - 0xF8)
                self.assertTrue(machine.cf and machine.zf)

    def test_pop_disp8_and_rex_b(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                machine = self.machine(module)
                self.step(module, machine, [0x8F, 0x43, 0x10])  # pop qword [rbx+0x10]
                self.assertEqual(machine.memory.read(module.HEAP_BASE + 0x50, 8), VALUE)
                machine = self.machine(module)
                machine.regs[8] = module.HEAP_BASE + 0x80
                self.step(module, machine, [0x41, 0x8F, 0x00])  # pop qword [r8]
                self.assertEqual(machine.memory.read(module.HEAP_BASE + 0x80, 8), VALUE)

    def test_pop_register_and_rsp(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                machine = self.machine(module)
                self.step(module, machine, [0x8F, 0xC0])  # pop rax
                self.assertEqual(machine.regs[module.RAX], VALUE)
                self.assertEqual(machine.regs[module.RSP], module.STACK_TOP - 0xF8)
                machine = self.machine(module)
                self.step(module, machine, [0x8F, 0xC4])  # pop rsp
                self.assertEqual(machine.regs[module.RSP], VALUE)

    def test_pop_rsp_memory_stores_after_increment(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                machine = self.machine(module)
                old_rsp = machine.regs[module.RSP]
                machine.memory.write(old_rsp + 8, 8, PRESET)
                self.step(module, machine, [0x8F, 0x04, 0x24])  # pop qword [rsp]
                self.assertEqual(machine.regs[module.RSP], old_rsp + 8)
                self.assertEqual(machine.memory.read(old_rsp + 8, 8), VALUE)
                self.assertEqual(machine.memory.read(old_rsp, 8), VALUE)

    def test_pop_word_66h(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                machine = self.machine(module)
                self.step(module, machine, [0x66, 0x8F, 0x03])  # pop word [rbx]
                self.assertEqual(
                    machine.memory.read(module.HEAP_BASE + 0x40, 8),
                    (PRESET & ~0xFFFF) | (VALUE & 0xFFFF))
                self.assertEqual(machine.regs[module.RSP], module.STACK_TOP - 0xFE)

    def test_rejections_and_control(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                for code in ([0x8F, 0xC8], [0xF3, 0x8F, 0x03], [0xF2, 0x8F, 0x03]):
                    data = bytes(code) + b"\x90" * 16
                    with self.assertRaises(module.EvidenceError):
                        module.decode(lambda va, n: data[va - CODE:va - CODE + n], CODE)
                machine = self.machine(module)
                self.step(module, machine, [0x58])  # pop rax control
                self.assertEqual(machine.regs[module.RAX], VALUE)


if __name__ == "__main__":
    unittest.main()

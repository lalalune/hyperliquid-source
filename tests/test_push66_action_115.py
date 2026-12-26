#!/usr/bin/env python3
"""Regression tests: 66h PUSH imm8 / PUSH r/m in two action tools (#115).

action_timed_router_115 (timed action router at 0x55f99b0) and
action_wire_nonce_admission_115 (order-nonce admission at 0x4228080)
already decode PUSH imm8 (6A) and PUSH r/m (FF /6), but hardcoded an
8-byte push. With a 66h operand-size prefix both forms are 16-bit
pushes: RSP drops by 2 and only the low word is stored (the imm8 is
sign-extended to 16 bits). REX.W overrides 66h back to a 64-bit push,
and the unprefixed forms stay 64-bit.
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


MODULES = [load("action_timed_router_115"), load("action_wire_nonce_admission_115")]


def run(mod, hexcode, rax=0x1122334455667788):
    machine = mod.Machine(None)
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    machine.regs[mod.RAX] = rax
    code = bytes.fromhex(hexcode).ljust(16, b"\0")
    row = mod.decode(lambda va, n: code[:n], 0x1000)
    before = machine.regs[mod.RSP]
    machine.step(row)
    return machine, before - machine.regs[mod.RSP]


class Push66(unittest.TestCase):
    def test_push_imm8_66_is_word(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                machine, delta = run(mod, "666aff")  # push word -1
                self.assertEqual(delta, 2)
                self.assertEqual(machine.memory.read(machine.regs[mod.RSP], 2), 0xFFFF)
                machine, delta = run(mod, "666a7f")  # push word 0x7f
                self.assertEqual(delta, 2)
                self.assertEqual(machine.memory.read(machine.regs[mod.RSP], 2), 0x007F)

    def test_push_rm16_register_and_memory(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                machine, delta = run(mod, "66fff0")  # push ax
                self.assertEqual(delta, 2)
                self.assertEqual(machine.memory.read(machine.regs[mod.RSP], 2), 0x7788)
                # push word [rax], with rax pointing into the heap
                machine = mod.Machine(None)
                machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
                machine.regs[mod.RAX] = mod.HEAP_BASE + 0x40
                machine.memory.write(mod.HEAP_BASE + 0x40, 8, 0x1122334455667788)
                code = bytes.fromhex("66ff30").ljust(16, b"\0")  # push word [rax]
                row = mod.decode(lambda va, n: code[:n], 0x1000)
                before = machine.regs[mod.RSP]
                machine.step(row)
                self.assertEqual(before - machine.regs[mod.RSP], 2)
                self.assertEqual(machine.memory.read(machine.regs[mod.RSP], 2), 0x7788)

    def test_unprefixed_and_rexw_stay_qword(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                machine, delta = run(mod, "6aff")  # push qword -1
                self.assertEqual(delta, 8)
                self.assertEqual(machine.memory.read(machine.regs[mod.RSP], 8),
                                 0xFFFFFFFFFFFFFFFF)
                machine, delta = run(mod, "66486a7f")  # REX.W overrides 66h
                self.assertEqual(delta, 8)
                self.assertEqual(machine.memory.read(machine.regs[mod.RSP], 8), 0x7F)
                machine, delta = run(mod, "fff0")  # push rax
                self.assertEqual(delta, 8)
                self.assertEqual(machine.memory.read(machine.regs[mod.RSP], 8),
                                 0x1122334455667788)
                machine, delta = run(mod, "6648fff0")  # push rax, REX.W over 66h
                self.assertEqual(delta, 8)
                self.assertEqual(machine.memory.read(machine.regs[mod.RSP], 8),
                                 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()

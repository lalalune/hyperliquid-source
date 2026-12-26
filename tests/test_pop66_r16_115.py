#!/usr/bin/env python3
"""Regression tests: 66h PUSH/POP r16 in two node #115 tools.

action_wire_signing_digest_115 (user-signed action EIP-712 digest
wrappers) and book_slab_link_115 (order-slab insert/unlink bodies)
already decode PUSH/POP r64 (50+r/58+r), but hardcoded 8-byte stack slots. With a
66h operand-size prefix the form is POP r16: RSP rises by 2, only the
low word is loaded, and the upper 48 bits of the destination register
are preserved. REX.W overrides 66h back to a 64-bit pop, and the
unprefixed form stays 64-bit. Sibling bole_index_writer_115 already
carries this width rule.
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


MODULES = [load("action_wire_signing_digest_115"), load("book_slab_link_115")]


def run(mod, hexcode):
    machine = mod.Machine(None)
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    machine.regs[mod.RAX] = 0x1122334455667788
    machine.regs[mod.RBX] = 0xAABBCCDDEEFF0011
    machine.memory.write(machine.regs[mod.RSP], 8, 0x99AABBCCDDEEBEEF)
    code = bytes.fromhex(hexcode).ljust(16, b"\0")
    row = mod.decode(lambda va, n: code[:n], 0x1000)
    before = machine.regs[mod.RSP]
    machine.step(row)
    return machine, machine.regs[mod.RSP] - before


class Pop66(unittest.TestCase):
    def test_pop_r16_66_is_word_and_preserves_upper(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                machine, delta = run(mod, "6658")  # pop ax
                self.assertEqual(delta, 2)
                self.assertEqual(machine.regs[mod.RAX], 0x112233445566BEEF)
                machine, delta = run(mod, "665b")  # pop bx
                self.assertEqual(delta, 2)
                self.assertEqual(machine.regs[mod.RBX], 0xAABBCCDDEEFFBEEF)

    def test_unprefixed_and_rexw_stay_qword(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                machine, delta = run(mod, "58")  # pop rax
                self.assertEqual(delta, 8)
                self.assertEqual(machine.regs[mod.RAX], 0x99AABBCCDDEEBEEF)
                machine, delta = run(mod, "664858")  # REX.W overrides 66h
                self.assertEqual(delta, 8)
                self.assertEqual(machine.regs[mod.RAX], 0x99AABBCCDDEEBEEF)

    def test_push_r16_66_is_word_and_roundtrips(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                machine, delta = run(mod, "6650")  # push ax
                self.assertEqual(delta, -2)
                self.assertEqual(
                    machine.memory.read(machine.regs[mod.RSP], 2), 0x7788)
                # push ax; pop bx leaves RSP unchanged, bx low word = ax low
                machine2 = mod.Machine(None)
                machine2.regs[mod.RSP] = mod.STACK_TOP - 0x100
                machine2.regs[mod.RAX] = 0x1122334455667788
                machine2.regs[mod.RBX] = 0xAABBCCDDEEFF0011
                start = machine2.regs[mod.RSP]
                for hexcode in ("6650", "665b"):
                    code = bytes.fromhex(hexcode).ljust(16, b"\0")
                    machine2.step(mod.decode(lambda va, n: code[:n], 0x1000))
                self.assertEqual(machine2.regs[mod.RSP], start)
                self.assertEqual(machine2.regs[mod.RBX], 0xAABBCCDDEEFF7788)

    def test_push_unprefixed_and_rexw_stay_qword(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                machine, delta = run(mod, "50")  # push rax
                self.assertEqual(delta, -8)
                self.assertEqual(
                    machine.memory.read(machine.regs[mod.RSP], 8),
                    0x1122334455667788)
                machine, delta = run(mod, "664850")  # REX.W overrides 66h
                self.assertEqual(delta, -8)


if __name__ == "__main__":
    unittest.main()

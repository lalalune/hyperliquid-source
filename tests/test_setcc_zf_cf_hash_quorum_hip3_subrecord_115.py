#!/usr/bin/env python3
"""SETB/SETAE/SETE/SETBE/SETA (0F 92-94, 96, 97) in two #115 tools.

Both interpreters decoded only SETNE (0F 95) from the SETcc family,
even though they already evaluate the same ZF/CF conditions for
JB/JAE/JE/JNE/JBE/JA, so the five sibling byte stores all raised
"unsupported opcode".  Each writes 1 when its condition holds and 0
otherwise, preserves the rest of a register destination, and leaves
the flags untouched.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hash_quorum_state_wire_115"),
           load("hip3_subrecord_helpers_115")]
VA = 0x1000
# (opcode byte, condition as a function of (zf, cf))
SETCC = [(0x92, lambda zf, cf: cf),          # setb
         (0x93, lambda zf, cf: not cf),      # setae
         (0x94, lambda zf, cf: zf),          # sete
         (0x95, lambda zf, cf: not zf),      # setne (already worked)
         (0x96, lambda zf, cf: cf or zf),    # setbe
         (0x97, lambda zf, cf: not (cf or zf))]  # seta


class Image:
    def __init__(self, code):
        self.code = code.ljust(16, b"\x90")
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va - VA:va - VA + n]


def run(module, code, zf, cf, rax=0x11223344556677AA, rbx=0x20000000):
    image = Image(code + b"\xc3")
    machine = module.Machine(image, {})
    machine.regs[0] = rax
    machine.regs[3] = rbx
    machine.zf, machine.cf = zf, cf
    machine.run(VA)
    return machine


class SetccZfCf(unittest.TestCase):
    def test_register_destination_all_flag_combinations(self):
        for module in MODULES:
            for opcode, cond in SETCC:
                for zf in (False, True):
                    for cf in (False, True):
                        with self.subTest(module=module.__name__,
                                          opcode=hex(opcode), zf=zf, cf=cf):
                            # setcc al ; ret -- upper bits preserved.
                            m = run(module, bytes([0x0F, opcode, 0xC0]),
                                    zf, cf)
                            want = 1 if cond(zf, cf) else 0
                            self.assertEqual(m.regs[0],
                                             0x1122334455667700 | want)
                            self.assertEqual((m.zf, m.cf), (zf, cf))

    def test_memory_destination(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # sete byte [rbx] with ZF set, then clear-check form.
                m = run(module, bytes([0x0F, 0x94, 0x03]), True, False)
                self.assertEqual(m.mem[0x20000000], 1)
                m = run(module, bytes([0x0F, 0x97, 0x03]), True, False)
                self.assertEqual(m.mem[0x20000000], 0)

    def test_rex_extended_and_high_byte_guard(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 41 0f 94 c0 = sete r8b (REX.B), ZF set.
                image = Image(bytes.fromhex("410f94c0") + b"\xc3")
                machine = module.Machine(image, {})
                machine.regs[8] = 0x11223344556677AA
                machine.zf, machine.cf = True, False
                machine.run(VA)
                self.assertEqual(machine.regs[8], 0x1122334455667701)
                # Without REX, rm=4..7 is a legacy high-byte register
                # and stays refused, as for SETNE before.
                with self.assertRaises(module.Reject):
                    run(module, bytes([0x0F, 0x94, 0xC4]), True, False)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""MOV r8, r/m8 (0x8A) in two #115 tools.

Both interpreters decode the byte store MOV r/m8, r8 (0x88) and the
wider loads MOV r, r/m (0x8B) -- as do their ledger siblings, which
model the whole 88/89/8A/8B quartet -- but rejected the byte load
0x8A itself with "unsupported opcode".  The destination's upper bits
are preserved, 66h/REX.W do not widen the byte operand, REX.R/REX.B
select r8b..r15b, any REX makes regs 4-7 SPL/BPL/SIL/DIL, the legacy
high-byte forms without REX stay refused, and flags are untouched.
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
           load("hip3_limits_schema_codec_115")]
VA = 0x1000


class Image:
    def __init__(self, code):
        self.code = code.ljust(16, b"\x90")
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va - VA:va - VA + n]


def run(module, code, regs=None, mem=None, zf=True, cf=True):
    machine = module.Machine(Image(code + b"\xc3"), {})
    for r, v in (regs or {}).items():
        machine.regs[r] = v
    for addr, v in (mem or {}).items():
        machine.mem[addr] = v
    machine.zf, machine.cf = zf, cf
    machine.run(VA)
    return machine


class MovR8(unittest.TestCase):
    def test_reg_and_mem_load_preserve_upper(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 8a c1 = mov cl, al; only AL changes.
                m = run(module, bytes.fromhex("8ac1"),
                        {0: 0x1122334455667788, 1: 0xAABBCCDDEEFF005A})
                self.assertEqual(m.regs[0], 0x112233445566775A)
                self.assertEqual((m.zf, m.cf), (True, True))
                # 8a 01 = mov (%rcx), al
                m = run(module, bytes.fromhex("8a01"),
                        {0: 0x1122334455667788, 1: 0x10000000},
                        mem={0x10000000: 0x3C})
                self.assertEqual(m.regs[0], 0x112233445566773C)

    def test_rex_and_prefix_width(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 41 8a c0 = mov r8b, al
                m = run(module, bytes.fromhex("418ac0"),
                        {0: 0x1122334455667788, 8: 0xAABBCCDDEEFF005A})
                self.assertEqual(m.regs[0], 0x112233445566775A)
                # 44 8a c1 = mov cl, r8b
                m = run(module, bytes.fromhex("448ac1"),
                        {1: 0xAABBCCDDEEFF005A, 8: 0x1122334455667788})
                self.assertEqual(m.regs[8], 0x112233445566775A)
                # 40 8a e8 = mov al, bpl (REX makes reg 5 = BPL)
                m = run(module, bytes.fromhex("408ae8"),
                        {0: 0x5A, 5: 0x1122334455667700})
                self.assertEqual(m.regs[5], 0x112233445566775A)
                # 66 8a c1 / 48 8a c1: still a byte load.
                for code in ("668ac1", "488ac1"):
                    m = run(module, bytes.fromhex(code),
                            {0: 0x1122334455667788, 1: 0x5A},
                            zf=False, cf=False)
                    self.assertEqual(m.regs[0], 0x112233445566775A)
                    self.assertEqual((m.zf, m.cf), (False, False))

    def test_legacy_high_byte_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 8a e0 = mov al, ah and 8a c4 = mov ah, al: the
                # high-byte registers are not modelled.
                for code in ("8ae0", "8ac4"):
                    with self.assertRaises(module.Reject):
                        run(module, bytes.fromhex(code),
                            {0: 0x1122334455667788})

    def test_store_sibling_unchanged(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 88 c1 = mov al, cl still stores the low byte.
                m = run(module, bytes.fromhex("88c1"),
                        {0: 0x5A, 1: 0x1122334455667788})
                self.assertEqual(m.regs[1], 0x112233445566775A)


if __name__ == "__main__":
    unittest.main()

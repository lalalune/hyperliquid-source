#!/usr/bin/env python3
"""AND r/m, r (0x21) / AND r, r/m (0x23) in two #115 tools.

Both interpreters decode the reg/mem logic siblings OR (0x09/0x0b)
and XOR (0x31/0x33), plus AND in its immediate (0x25, group-1 /4)
and TEST (0x85) forms -- the executor already models 'and' -- but
rejected the register/memory AND forms 0x21/0x23 themselves with
"unsupported opcode".  AND clears CF and OF and sets ZF/SF from the
result; operand size follows 66h/REX.W as for the sibling forms,
32-bit writes zero-extend and 16-bit writes preserve the upper bits.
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


MODULES = [load("hip3_disabled_state_codec_115"),
           load("hip3_limits_schema_codec_115")]
VA = 0x1000


class Image:
    def __init__(self, code):
        self.code = code.ljust(16, b"\x90")
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va - VA:va - VA + n]


def run(module, code, regs=None, mem=None):
    machine = module.Machine(Image(code + b"\xc3"), {})
    for r, v in (regs or {}).items():
        machine.regs[r] = v
    for addr, v in (mem or {}).items():
        machine.mem[addr] = v
    machine.zf = machine.cf = True
    if hasattr(machine, "of"):
        machine.of = True
    machine.run(VA)
    return machine


def mem32(value):
    return {0x10000000 + k: (value >> (8 * k)) & 0xFF for k in range(4)}


class AndRegMem(unittest.TestCase):
    def test_reg_forms_and_flags(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 21 c8 = and ecx, eax: eax &= ecx, zero-extended.
                m = run(module, bytes.fromhex("21c8"),
                        {0: 0x1122334455667788, 1: 0xAABBCCDDEEFF0F0F})
                self.assertEqual(m.regs[0], 0x55667788 & 0xEEFF0F0F)
                self.assertEqual((m.zf, m.cf), (False, False))
                if hasattr(m, "of"):
                    self.assertFalse(m.of)
                # 23 c8 = and eax, ecx: ecx &= eax; zero result sets ZF.
                m = run(module, bytes.fromhex("23c8"),
                        {0: 0x0F0F0F0F, 1: 0x11223344F0F0F0F0})
                self.assertEqual(m.regs[1], 0)
                self.assertEqual((m.zf, m.cf), (True, False))

    def test_mem_forms(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 21 01 = and eax, (%rcx): memory dword &= eax.
                m = run(module, bytes.fromhex("2101"),
                        {0: 0x0FF00FF0, 1: 0x10000000},
                        mem=mem32(0xF0F0F0F0))
                got = int.from_bytes(
                    bytes(m.mem[0x10000000 + k] for k in range(4)), "little")
                self.assertEqual(got, 0x00F000F0)
                # 23 01 = and (%rcx), eax: eax &= memory dword.
                m = run(module, bytes.fromhex("2301"),
                        {0: 0x11223344F0F0F0F0, 1: 0x10000000},
                        mem=mem32(0x0FF00FF0))
                self.assertEqual(m.regs[0], 0x00F000F0)

    def test_widths_and_rex(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 48 21 c8 = and rcx, rax (full 64-bit).
                m = run(module, bytes.fromhex("4821c8"),
                        {0: 0x1122334455667788, 1: 0xAABBCCDDEEFF0F0F})
                self.assertEqual(m.regs[0],
                                 0x1122334455667788 & 0xAABBCCDDEEFF0F0F)
                # 66 23 c8 = and ax, cx: only CX changes.
                m = run(module, bytes.fromhex("6623c8"),
                        {0: 0x0F0F, 1: 0x112233445566F0F0})
                self.assertEqual(m.regs[1], 0x1122334455660000)
                self.assertTrue(m.zf)
                # 4c 21 c0 = and r8, rax (REX.W+R source).
                m = run(module, bytes.fromhex("4c21c0"),
                        {0: 0xFFFFFFFFFFFFFFFF, 8: 0x0F0F0F0F0F0F0F0F})
                self.assertEqual(m.regs[0], 0x0F0F0F0F0F0F0F0F)
                # 49 23 c0 = and r8, rax (REX.W+B r/m source, to_reg).
                m = run(module, bytes.fromhex("4923c0"),
                        {0: 0xF0F0F0F0F0F0F0F0, 8: 0x0FF00FF00FF00FF0})
                self.assertEqual(m.regs[0], 0x00F000F000F000F0)

    def test_siblings_unchanged(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 09 c8 = or ecx, eax; 31 c8 = xor ecx, eax;
                # 83 e0 0f = and eax, 0xf (group-1 immediate).
                m = run(module, bytes.fromhex("09c8"),
                        {0: 0x1122334455667788, 1: 0x0F})
                self.assertEqual(m.regs[0], 0x5566778F)
                m = run(module, bytes.fromhex("31c8"),
                        {0: 0x1122334455667788, 1: 0xFF})
                self.assertEqual(m.regs[0], 0x55667777)
                m = run(module, bytes.fromhex("83e00f"),
                        {0: 0x1122334455667788})
                self.assertEqual(m.regs[0], 0x08)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""MOVZX r, r/m16 (0F B7) in the re015 chain/spot-mark interpreters (#115).

Both tools modelled the byte sibling MOVZX r, r/m8 (0F B6) but rejected
0F B7 as an unsupported opcode.  The same byte sequences run on both
machines: 32-bit destination zero-extends, REX.W destination is 64-bit,
66h destination is 16-bit and preserves the upper bits, REX.W wins over
66h, memory source, REX.R/REX.B extension, and flags are untouched.
"""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = 0x400000
SCRATCH = 0x1000_0000


def load(name):
    for stub in ("elf_index", "fde_extents"):
        if stub not in sys.modules:
            mod = types.ModuleType(stub)
            mod.sections = lambda data: []
            mod.unwind_index = lambda data: []
            mod.eh_frame_records = lambda data: []
            sys.modules[stub] = mod
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [load("re015_chain_codec_115"), load("re015_spot_mark_codec_115")]


class FakeImage:
    def __init__(self, code):
        self.code = code

    def read(self, va, n):
        off = va - BASE
        chunk = self.code[off:off + n]
        return chunk + b"\x00" * (n - len(chunk))


class Movzx16Test(unittest.TestCase):
    def run_code(self, mod, code, regs=None, mem16=None):
        machine = mod.Machine(FakeImage(code + b"\xc3"), {})
        for reg, value in (regs or {}).items():
            machine.regs[reg] = value
        if mem16 is not None:
            machine.store(SCRATCH, mem16, 2)
        machine.zf = machine.cf = True
        machine.run(BASE)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.cf)
        return machine

    def check(self, code, regs, expected, mem16=None):
        for mod in MODULES:
            with self.subTest(module=mod.__name__, code=code.hex()):
                machine = self.run_code(mod, code, regs, mem16)
                for reg, value in expected.items():
                    self.assertEqual(machine.regs[reg], value)

    def test_movzx_eax_bx_zero_extends(self):
        # 0f b7 c3  movzx eax, bx  (only the low word of rbx is read)
        self.check(bytes.fromhex("0fb7c3"),
                   {0: 0xFFFF_FFFF_FFFF_FFFF, 3: 0xAAAA_BBBB_CCCC_1234},
                   {0: 0x1234, 3: 0xAAAA_BBBB_CCCC_1234})

    def test_movzx_rax_bx_rex_w(self):
        # 48 0f b7 c3  movzx rax, bx
        self.check(bytes.fromhex("480fb7c3"),
                   {0: 0xFFFF_FFFF_FFFF_FFFF, 3: 0x8001},
                   {0: 0x8001})

    def test_movzx_ax_bx_66_preserves_upper(self):
        # 66 0f b7 c3  movzx ax, bx  (16-bit write keeps bits 63..16)
        self.check(bytes.fromhex("660fb7c3"),
                   {0: 0x1122_3344_5566_7788, 3: 0xBEEF},
                   {0: 0x1122_3344_5566_BEEF})

    def test_rex_w_wins_over_66(self):
        # 66 48 0f b7 c3  movzx rax, bx  (REX.W overrides operand-size)
        self.check(bytes.fromhex("66480fb7c3"),
                   {0: 0xFFFF_FFFF_FFFF_FFFF, 3: 0xBEEF},
                   {0: 0xBEEF})

    def test_movzx_eax_memory_word(self):
        # 0f b7 03  movzx eax, word [rbx]
        self.check(bytes.fromhex("0fb703"),
                   {0: 0xFFFF_FFFF_FFFF_FFFF, 3: SCRATCH},
                   {0: 0x8001}, mem16=0x8001)

    def test_movzx_rex_r_and_b(self):
        # 4d 0f b7 c0  movzx r8, r8w
        self.check(bytes.fromhex("4d0fb7c0"),
                   {8: 0xFFFF_FFFF_FFFF_1234},
                   {8: 0x1234})
        # 44 0f b7 c3  movzx r8d, bx
        self.check(bytes.fromhex("440fb7c3"),
                   {8: 0xFFFF_FFFF_FFFF_FFFF, 3: 0x00FF},
                   {8: 0x00FF})

    def test_decode_and_byte_sibling_control(self):
        for mod in MODULES:
            ins = mod.decode(FakeImage(bytes.fromhex("0fb7c3")), BASE)
            self.assertEqual(ins.op, "movzx16")
            self.assertEqual(ins.length, 3)
            self.assertEqual(ins.reg, 0)
            self.assertEqual(ins.rm, ("reg", 3))
        # 0f b6 c3  movzx eax, bl  still works
        self.check(bytes.fromhex("0fb6c3"),
                   {0: 0xFFFF_FFFF_FFFF_FFFF, 3: 0x1234},
                   {0: 0x34})


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Standalone tests: legacy high-byte r/m operands and the 6-bit
shift-count mask in hip3_disabled_state_codec_115 and
hip3_limits_schema_codec_115 (#115)."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for name in ("elf_index", "fde_extents"):
    stub = types.ModuleType(name)
    stub.sections = lambda data: []
    stub.eh_frame_records = lambda blob, secs: (None, [])
    sys.modules.setdefault(name, stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


disabled = load("hip3_disabled_state_codec_115")
limits = load("hip3_limits_schema_codec_115")


class StubImage:
    def __init__(self, code, base=0x1000):
        self.code, self.base, self.cache = bytes(code), base, {}

    def read(self, va, n):
        chunk = self.code[va - self.base:va - self.base + n]
        return chunk + b"\xcc" * (n - len(chunk))


# Byte forms whose r/m operand names AH/CH/DH/BH without a REX prefix.
COMMON_HIGHBYTE_RM = (
    [0x88, 0xC4],              # mov ah, al
    [0x88, 0xFC],              # mov ah, bh (reg side already refused)
    [0xC6, 0xC4, 0x01],        # mov ah, 1
    [0x0F, 0xB6, 0xC4],        # movzx eax, ah
    [0x0F, 0xB6, 0xFC],        # movzx eax, bh
)
DISABLED_EXTRA_HIGHBYTE_RM = (
    [0x80, 0xC4, 0x01],        # add ah, 1
    [0xC0, 0xE4, 0x01],        # shl ah, 1
)


class HighByteTests(unittest.TestCase):
    def check(self, mod, forms):
        for code in forms:
            with self.assertRaises(mod.Reject, msg=bytes(code).hex()):
                mod.decode(StubImage(code), 0x1000)

    def test_disabled_highbyte_rm_refused(self):
        self.check(disabled, COMMON_HIGHBYTE_RM + DISABLED_EXTRA_HIGHBYTE_RM)

    def test_limits_highbyte_rm_refused(self):
        self.check(limits, COMMON_HIGHBYTE_RM)

    def test_rex_and_memory_controls_decode(self):
        for mod in (disabled, limits):
            # Any REX prefix turns r/m 4-7 into SPL/BPL/SIL/DIL.
            for code in ([0x40, 0x88, 0xC4], [0x40, 0xC6, 0xC4, 0x01],
                         [0x40, 0x0F, 0xB6, 0xC4],
                         [0x88, 0x00], [0xC6, 0x00, 0x01], [0x0F, 0xB6, 0x00],
                         [0x88, 0xC0], [0x0F, 0xB6, 0xC0]):
                ins = mod.decode(StubImage(code), 0x1000)
                self.assertEqual(ins.length, len(code), bytes(code).hex())
        # Word movzx source is not a byte register: 0f b7 c4 = movzx eax, sp.
        ins = disabled.decode(StubImage([0x0F, 0xB7, 0xC4]), 0x1000)
        self.assertEqual(ins.op, "movzx16")


class ShlCountTests(unittest.TestCase):
    def run_shl(self, mod, count, al=0xFF):
        # shl al, count; ret
        m = mod.Machine(StubImage([0xC0, 0xE0, count, 0xC3]), {})
        m.regs[0] = 0x1122334455667700 | al
        m.zf = m.cf = True  # must be overwritten by a non-zero count
        m.run(0x1000)
        return m

    def test_byte_count_is_masked_to_5_bits(self):
        # Only a 64-bit operand has a 6-bit count: shl al, 32 changes nothing.
        for mod in (disabled, limits):
            m = self.run_shl(mod, 32)
            self.assertEqual(m.regs[0], 0x11223344556677FF)
            self.assertTrue(m.zf and m.cf)
            m = self.run_shl(mod, 33, al=0x81)
            self.assertEqual(m.regs[0], 0x1122334455667702)
            self.assertTrue(m.cf)
            self.assertFalse(m.zf)

    def test_count_controls(self):
        for mod in (disabled, limits):
            m = self.run_shl(mod, 1, al=0x81)
            self.assertEqual(m.regs[0] & 0xFF, 0x02)
            self.assertTrue(m.cf)
            self.assertFalse(m.zf)
            m = self.run_shl(mod, 8, al=0x01)
            self.assertEqual(m.regs[0] & 0xFF, 0x00)
            self.assertTrue(m.cf)
            self.assertTrue(m.zf)


if __name__ == "__main__":
    unittest.main()

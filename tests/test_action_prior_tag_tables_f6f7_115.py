#!/usr/bin/env python3
"""Group-3 F6/F7 forms (TEST imm, NOT, NEG) in the #115 interpreters.

Neither action_prior_key_wrapper_115 nor action_tag_tables_115 decoded
any F6/F7 encoding, although both model CF/ZF: TEST r/m, imm (/0)
clears CF (and OF where modelled), NOT r/m (/2) writes the ones'
complement and leaves every flag unchanged, and NEG r/m (/3) is
0 - operand, so CF is set unless the operand is zero and OF only for
the most negative value.  Only /0 carries an immediate, after the
ModRM byte, which a rip-relative displacement must skip over.
"""
import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
stub = types.ModuleType("elf_index")
stub.sections = lambda blob: []
sys.modules.setdefault("elf_index", stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PRIOR = load("action_prior_key_wrapper_115")
TABLES = load("action_tag_tables_115")
M64 = (1 << 64) - 1
CODE = 0x100000
DATA = 0x200000


class FakeCode:
    def __init__(self, base, code):
        self.base, self.code = base, code

    def byte_at(self, va):
        return self.code[va - self.base]


def run_prior(code, regs=None, flags=None, mem=None):
    m = PRIOR.Machine(FakeCode(CODE, code), {})
    m.rip = CODE
    for reg, value in (regs or {}).items():
        m.r[reg] = value
    m.f.update(flags or {})
    if mem:
        m.wr(DATA, 8, mem)
    m.step()
    return m


class FakeImage:
    """The interpreter fetches from the image, not from the regions."""

    def __init__(self, code):
        self.code = code.ljust(0x40, b"\x90")

    def read(self, va, n):
        return self.code[va - CODE:va - CODE + n]


def run_tables(code, regs=None, cf=0, zf=0, mem=None):
    mem_obj = TABLES.Mem(FakeImage(code))
    mem_obj.add(DATA, 0x100)
    if mem is not None:
        mem_obj.w(DATA, 8, mem)
    emu = TABLES.Emu(mem_obj)
    emu.rip = CODE
    for reg, value in (regs or {}).items():
        emu.r[reg] = value
    emu.cf, emu.zf = cf, zf
    emu.step()
    return emu


class PriorGroup3(unittest.TestCase):
    def test_not32_zero_extends_and_keeps_flags(self):
        m = run_prior(bytes.fromhex("f7d0"), {0: 0xDEADBEEF0000000F},
                      dict(c=1, z=1, s=1, o=1, p=0))
        self.assertEqual(m.r[0], 0xFFFFFFF0)
        self.assertEqual(m.f, dict(c=1, z=1, s=1, o=1, p=0))

    def test_not8_preserves_upper(self):
        m = run_prior(bytes.fromhex("f6d0"), {0: 0x123456789ABCDEF0})
        self.assertEqual(m.r[0], 0x123456789ABCDE0F)

    def test_neg64_carry_and_overflow(self):
        m = run_prior(bytes.fromhex("48f7d8"), {0: 5})
        self.assertEqual((m.r[0], m.f["c"], m.f["z"], m.f["o"]), (M64 - 4, 1, 0, 0))
        m = run_prior(bytes.fromhex("48f7d8"), {0: 0})
        self.assertEqual((m.r[0], m.f["c"], m.f["z"]), (0, 0, 1))
        m = run_prior(bytes.fromhex("48f7d8"), {0: 1 << 63})
        self.assertEqual((m.r[0], m.f["c"], m.f["o"], m.f["s"]), (1 << 63, 1, 1, 1))

    def test_neg8_memory(self):
        m = run_prior(bytes.fromhex("f618"), {0: DATA}, mem=0x80)
        self.assertEqual((m.rd(DATA, 1), m.f["c"], m.f["o"]), (0x80, 1, 1))

    def test_test_imm32_clears_cf_of(self):
        code = bytes.fromhex("f7c0") + struct.pack("<I", 0xF0)
        m = run_prior(code, {0: 0x0F}, dict(c=1, o=1))
        self.assertEqual((m.r[0], m.f["z"], m.f["c"], m.f["o"]), (0x0F, 1, 0, 0))
        m = run_prior(code, {0: 0xFF}, dict(c=1, o=1))
        self.assertEqual((m.f["z"], m.f["c"], m.f["o"]), (0, 0, 0))

    def test_test_imm8_and_imm16(self):
        m = run_prior(bytes.fromhex("f6c00f"), {0: 0xF0})
        self.assertEqual(m.f["z"], 1)
        m = run_prior(bytes.fromhex("66f7c0") + struct.pack("<H", 0xFF00), {0: 0x00FF})
        self.assertEqual((m.f["z"], m.rip), (1, CODE + 5))

    def test_test_rip_relative_skips_immediate(self):
        disp = DATA - (CODE + 6 + 4)
        code = bytes.fromhex("f705") + struct.pack("<i", disp) + struct.pack("<I", 0x10)
        m = run_prior(code, mem=0x10)
        self.assertEqual((m.f["z"], m.rip), (0, CODE + 10))

    def test_mul_form_still_rejected_and_add_control(self):
        with self.assertRaises(PRIOR.Fail):
            run_prior(bytes.fromhex("f7e0"), {0: 3})
        m = run_prior(bytes.fromhex("01d8"), {0: 2, 3: 3})
        self.assertEqual(m.r[0], 5)


class TablesGroup3(unittest.TestCase):
    def test_not32_zero_extends_and_keeps_flags(self):
        e = run_tables(bytes.fromhex("f7d0"), {0: 0xDEADBEEF0000000F}, cf=1, zf=1)
        self.assertEqual((e.r[0], e.cf, e.zf), (0xFFFFFFF0, 1, 1))

    def test_not8_preserves_upper(self):
        e = run_tables(bytes.fromhex("f6d0"), {0: 0x123456789ABCDEF0})
        self.assertEqual(e.r[0], 0x123456789ABCDE0F)

    def test_neg64_carry(self):
        e = run_tables(bytes.fromhex("48f7d8"), {0: 5})
        self.assertEqual((e.r[0], e.cf, e.zf), (M64 - 4, 1, 0))
        e = run_tables(bytes.fromhex("48f7d8"), {0: 0})
        self.assertEqual((e.r[0], e.cf, e.zf), (0, 0, 1))

    def test_neg8_memory(self):
        e = run_tables(bytes.fromhex("f618"), {0: DATA}, mem=0x80)
        self.assertEqual((e.mem.u(DATA, 1), e.cf, e.zf), (0x80, 1, 0))

    def test_test_imm32_clears_cf(self):
        code = bytes.fromhex("f7c0") + struct.pack("<I", 0xF0)
        e = run_tables(code, {0: 0x0F}, cf=1)
        self.assertEqual((e.r[0], e.zf, e.cf), (0x0F, 1, 0))
        e = run_tables(code, {0: 0xFF}, cf=1)
        self.assertEqual((e.zf, e.cf), (0, 0))

    def test_test_imm8_and_imm16(self):
        e = run_tables(bytes.fromhex("f6c00f"), {0: 0xF0})
        self.assertEqual(e.zf, 1)
        e = run_tables(bytes.fromhex("66f7c0") + struct.pack("<H", 0xFF00), {0: 0x00FF})
        self.assertEqual((e.zf, e.rip), (1, CODE + 5))

    def test_test_rip_relative_skips_immediate(self):
        disp = DATA - (CODE + 6 + 4)
        code = bytes.fromhex("f705") + struct.pack("<i", disp) + struct.pack("<I", 0x10)
        e = run_tables(code, mem=0x10)
        self.assertEqual((e.zf, e.rip), (0, CODE + 10))

    def test_mul_form_still_rejected_and_add_control(self):
        with self.assertRaises(TABLES.Fault):
            run_tables(bytes.fromhex("f7e0"), {0: 3})
        e = run_tables(bytes.fromhex("01d8"), {0: 2, 3: 3})
        self.assertEqual(e.r[0], 5)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""POPCNT (F3 0F B8) in the #115 interpreters.

Neither open_order_threshold_115 nor rmp_pair_vec_115 decoded POPCNT,
although both decode the neighbouring F3 0F BC TZCNT and model
register/memory sources at 16/32/64-bit operand widths.  POPCNT counts
the set bits of the source at the operand width: a 16-bit form keeps
the destination's upper bits, a 32-bit form zero-extends it, and the
64-bit form replaces it.  CF/OF/SF/PF are cleared and ZF reports a
zero source.  Without the mandatory F3 prefix (plain or F2 0F B8) the
encoding is not POPCNT and still fails closed in both subsets.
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


OPEN = load("open_order_threshold_115")
RMP = load("rmp_pair_vec_115")
CODE = 0x1000
PRESET = 0xAABBCCDDEEFF0011


class RmpImage:
    def __init__(self, code):
        self.raw = bytes(code)
        self.relative = {}

    def code(self, va, n):
        chunk = self.raw[va - CODE:va - CODE + n] if va >= CODE else b""
        return chunk + b"\x90" * (n - len(chunk))


def run_rmp(code, regs=None, mem_value=None):
    machine = RMP.Machine(RmpImage(code))
    machine.regs[0] = PRESET
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    if mem_value is not None:
        machine.add_region(0x100000, 0x100)
        machine.store(0x100000, 8, mem_value)
        machine.regs[3] = 0x100000
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    machine.step(CODE)
    return machine


def run_open(code, regs=None, mem_value=None):
    ins = OPEN.decode_one(bytes(code) + b"\xc3", 0, CODE)
    ret = OPEN.decode_one(b"\xc3", 0, CODE + ins.size)
    machine = OPEN.Machine(None, [ins, ret])
    machine.regs[0] = PRESET
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    if mem_value is not None:
        arena = machine.arena(0x100)
        machine.store(arena.base, 8, mem_value)
        machine.regs[3] = arena.base
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    machine.run(CODE)
    return machine


class PopcntTest(unittest.TestCase):
    def check_both(self, code, regs, want_rax, want_zf, mem_value=None):
        for machine in (run_open(code, regs, mem_value),
                        run_rmp(code, regs, mem_value)):
            self.assertEqual(machine.regs[0], want_rax)
            self.assertEqual(machine.zf, want_zf)
            self.assertFalse(machine.cf or machine.sf or machine.of or machine.pf)

    def test_64_bit_register(self):
        # popcnt rax, rcx ; 0xf0f0... has 32 set bits in 64
        self.check_both(b"\xf3\x48\x0f\xb8\xc1", {1: 0xF0F0F0F0F0F0F0F0}, 32, False)

    def test_32_bit_zero_extends_and_ignores_high_source(self):
        # popcnt eax, ecx ; only low 32 source bits count (0xffff = 16)
        self.check_both(b"\xf3\x0f\xb8\xc1", {1: 0xFFFFFFFF0000FFFF}, 16, False)

    def test_16_bit_keeps_upper_destination(self):
        # popcnt ax, cx ; 0x00ff = 8, upper 48 destination bits survive
        self.check_both(b"\x66\xf3\x0f\xb8\xc1", {1: 0xFFFFFFFFFFFFFF00 | 0xFF},
                        (PRESET & ~0xFFFF) | 8, False)

    def test_zero_source_sets_zf(self):
        self.check_both(b"\xf3\x48\x0f\xb8\xc1", {1: 0}, 0, True)

    def test_memory_source(self):
        # popcnt rax, [rbx]
        self.check_both(b"\xf3\x48\x0f\xb8\x03", {}, 7, False, mem_value=0x7F)

    def test_extended_registers(self):
        # popcnt r8, r9
        for machine in (run_open(b"\xf3\x4d\x0f\xb8\xc1", {9: 0b101101}),
                        run_rmp(b"\xf3\x4d\x0f\xb8\xc1", {9: 0b101101})):
            self.assertEqual(machine.regs[8], 4)
            self.assertFalse(machine.zf)

    def test_missing_f3_fails_closed(self):
        for code in (b"\x0f\xb8\xc1", b"\xf2\x0f\xb8\xc1"):
            with self.assertRaises(OPEN.EvidenceError):
                OPEN.decode_one(code, 0, CODE)
            with self.assertRaises(RMP.ToolError):
                run_rmp(code, {1: 1})


if __name__ == "__main__":
    unittest.main()

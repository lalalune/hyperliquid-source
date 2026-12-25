#!/usr/bin/env python3
"""CMPXCHG (0F B0/B1) in the #115 interpreters.

Neither order_value_gate_115 nor node_runtime_cli_validators_115
modelled CMPXCHG, although both model the accumulator, register/memory
operands and CMP-style flags at byte/16/32/64-bit widths (the gate
already models the neighbouring XADD 0F C0/C1).  CMPXCHG compares the
accumulator with r/m: on equality ZF is set and the register source
is stored into r/m; otherwise ZF is clear and r/m is loaded into the
accumulator (16-bit keeps the upper accumulator bits, 32-bit
zero-extends).  Flags are those of CMP accumulator, r/m.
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


GATE = load("order_value_gate_115")
NODE = load("node_runtime_cli_validators_115")
CODE = 0x1000
PRESET = 0xAABBCCDDEEFF0011
MEM = 0x200000


class Result:
    def __init__(self, regs, cf, zf, mem=None):
        self.regs, self.cf, self.zf, self.mem = regs, cf, zf, mem


class GateImage:
    def __init__(self, code):
        self.data = bytes(code) + b"\x90" * 16

    def fetch(self, va):
        return GATE.decode(self.data, va - CODE, va)


def run_gate(code, regs=None, mem_value=None):
    machine = GATE.Machine(GateImage(code), 0, 0)
    machine.regs[0] = GATE.const(PRESET)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = GATE.const(value)
    if mem_value is not None:
        machine.poke(MEM, 8, mem_value)
        machine.regs[3] = GATE.const(MEM)
    machine.pc = CODE
    machine.step()
    mem = machine.load(GATE.const(MEM), 8)
    return Result([None if r is None else r.v for r in machine.regs],
                  machine.flags[0], machine.flags[1],
                  None if mem is None else mem.v)


class NodeImage:
    def read(self, va, n):
        chunk = self.raw[va - CODE:va - CODE + n] if va >= CODE else b""
        return chunk + b"\x90" * (n - len(chunk))


def run_node(code, regs=None, mem_value=None):
    image = NodeImage()
    image.raw = bytes(code)
    emu = NODE.Emu(image)
    emu.regs[0] = PRESET
    for reg, value in (regs or {}).items():
        emu.regs[reg] = value
    if mem_value is not None:
        emu.wr(MEM, 8, mem_value)
        emu.regs[3] = MEM
    emu.ip = CODE
    emu.step()
    return Result(list(emu.regs), bool(emu.cf), bool(emu.zf), emu.rd(MEM, 8))


RUNNERS = (run_gate, run_node)


class CmpxchgTest(unittest.TestCase):
    def test_qword_equal_stores_source(self):
        # 48 0f b1 d9: cmpxchg rcx, rbx with rax == rcx
        for run in RUNNERS:
            m = run(b"\x48\x0f\xb1\xd9", {0: 0x1122334455667788,
                                          1: 0x1122334455667788, 3: 0x99})
            self.assertEqual(m.regs[1], 0x99)
            self.assertEqual(m.regs[0], 0x1122334455667788)
            self.assertTrue(m.zf)
            self.assertFalse(m.cf)

    def test_qword_unequal_loads_accumulator(self):
        for run in RUNNERS:
            m = run(b"\x48\x0f\xb1\xd9", {0: 5, 1: 9, 3: 0x99})
            self.assertEqual(m.regs[1], 9)
            self.assertEqual(m.regs[0], 9)
            self.assertFalse(m.zf)
            self.assertTrue(m.cf)  # CMP 5, 9 borrows

    def test_dword_unequal_zero_extends_accumulator(self):
        # 0f b1 ca: cmpxchg edx, ecx; eax preset high bits must clear
        for run in RUNNERS:
            m = run(b"\x0f\xb1\xca", {0: 0xFFFFFFFF00000005, 1: 7, 2: 9})
            self.assertEqual(m.regs[2], 9)
            self.assertEqual(m.regs[0], 9)
            self.assertFalse(m.zf)

    def test_word_equal_keeps_upper_bits(self):
        # 66 0f b1 ca: cmpxchg dx, cx with ax == dx
        for run in RUNNERS:
            m = run(b"\x66\x0f\xb1\xca",
                    {0: (PRESET & ~0xFFFF) | 0x1234, 1: 0x77,
                     2: (PRESET & ~0xFFFF) | 0x1234})
            self.assertEqual(m.regs[2], (PRESET & ~0xFFFF) | 0x77)
            self.assertTrue(m.zf)

    def test_byte_unequal_loads_al_only(self):
        # 0f b0 ca: cmpxchg dl, cl with al != dl
        for run in RUNNERS:
            m = run(b"\x0f\xb0\xca", {0: (PRESET & ~0xFF) | 0x05,
                                      1: 0x77, 2: 0x09})
            self.assertEqual(m.regs[2], 0x09)
            self.assertEqual(m.regs[0], (PRESET & ~0xFF) | 0x09)
            self.assertFalse(m.zf)

    def test_memory_equal_and_unequal(self):
        # 48 0f b1 0b: cmpxchg [rbx], rcx
        for run in RUNNERS:
            m = run(b"\x48\x0f\xb1\x0b", {0: 0x42, 1: 0x77}, mem_value=0x42)
            self.assertTrue(m.zf)
            self.assertEqual(m.mem, 0x77)
            m = run(b"\x48\x0f\xb1\x0b", {0: 0x42, 1: 0x77}, mem_value=0x43)
            self.assertFalse(m.zf)
            self.assertEqual(m.regs[0], 0x43)
            self.assertEqual(m.mem, 0x43)

    def test_rex_extended_registers(self):
        # 4d 0f b1 c1: cmpxchg r9, r8 with rax == r9
        for run in RUNNERS:
            m = run(b"\x4d\x0f\xb1\xc1", {0: 0x55, 8: 0x66, 9: 0x55})
            self.assertEqual(m.regs[9], 0x66)
            self.assertTrue(m.zf)


if __name__ == "__main__":
    unittest.main()

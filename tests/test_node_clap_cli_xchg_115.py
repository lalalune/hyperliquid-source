#!/usr/bin/env python3
"""XCHG 86/87 in the #115 interpreters.

node_runtime_clap_arg_display_115 decoded only 87 (xchg r/m, r at operand
size), so 86 (xchg r/m8, r8) was undecodable; node_runtime_cli_validators_115
decoded neither form.  XCHG swaps the two operands at the encoded width
(byte for 86 whatever 66h/REX.W say, 16/32/64 for 87 -- a 32-bit swap zeroes
bits 63:32 of both registers, a 16-bit swap preserves them) and leaves
every flag untouched.
"""
import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _stub = types.ModuleType(_name)
    _stub.sections = lambda blob: []
    _stub.eh_frame_records = lambda blob, sections=None: ([], [])
    _stub.fde_extents = lambda blob: ([], [])
    sys.modules.setdefault(_name, _stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CLAP = load("node_runtime_clap_arg_display_115")
NODE = load("node_runtime_cli_validators_115")
CODE = 0x1000
RAX, RCX, R8, R9 = 0, 1, 8, 9
PRESET = 0x1122334455667788


class ClapImage:
    def __init__(self, code):
        self.blob = bytes(code) + b"\x90" * 16

    def offset(self, va):
        if not CODE <= va < CODE + len(self.blob):
            raise CLAP.EvidenceError("outside fake image")
        return va - CODE


def run_clap(code, regs=None, mem=None):
    machine = CLAP.Machine(ClapImage(code))
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, raw in (mem or {}).items():
        machine.memory.put_bytes(addr, raw)
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    padded = bytes(code) + b"\x90" * 16
    row = CLAP.decode(lambda va, n: padded[va - CODE:va - CODE + n], CODE)
    machine.step(row)
    return machine


class NodeImage:
    relative = {}

    def __init__(self, code):
        self.code = bytes(code) + b"\x90" * 16

    def read(self, va, n):
        if not (CODE <= va and va + n <= CODE + len(self.code)):
            raise ValueError("outside fake image")
        return self.code[va - CODE:va - CODE + n]


def run_node(code, regs=None, mem=None):
    emu = NODE.Emu(NodeImage(code))
    for reg, value in (regs or {}).items():
        emu.regs[reg] = value
    for addr, raw in (mem or {}).items():
        for i, byte in enumerate(raw):
            emu.mem[addr + i] = byte
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = 1
    emu.ip = CODE
    emu.step()
    return emu


class XchgTests(unittest.TestCase):
    def both(self, code, regs=None):
        return run_clap(code, regs), run_node(code, regs)

    def assert_flags_kept(self, machines):
        for m in machines:
            self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_xchg_byte_registers(self):
        regs = {RAX: PRESET, RCX: 0xAABBCCDD11223344}
        # 86 c1 = xchg cl, al: only the low bytes swap, upper bits kept.
        machines = self.both(b"\x86\xc1", regs)
        for m in machines:
            self.assertEqual(m.regs[RAX], 0x1122334455667744)
            self.assertEqual(m.regs[RCX], 0xAABBCCDD11223388)
        self.assert_flags_kept(machines)
        # 66h and REX.W do not widen the byte form.
        for code in (b"\x66\x86\xc1", b"\x48\x86\xc1"):
            for m in self.both(code, regs):
                self.assertEqual(m.regs[RAX], 0x1122334455667744)
                self.assertEqual(m.regs[RCX], 0xAABBCCDD11223388)
        # Swapping a register with itself is a no-op.
        for m in self.both(b"\x86\xc0", regs):  # xchg al, al
            self.assertEqual(m.regs[RAX], PRESET)

    def test_xchg_operand_size_widths(self):
        regs = {RAX: PRESET, RCX: 0xAABBCCDD11223344}
        # 87 c1 = xchg ecx, eax: 32-bit swap zeroes bits 63:32 of both.
        machines = self.both(b"\x87\xc1", regs)
        for m in machines:
            self.assertEqual(m.regs[RAX], 0x11223344)
            self.assertEqual(m.regs[RCX], 0x55667788)
        self.assert_flags_kept(machines)
        # 66 87 c1 = xchg cx, ax: bits above 16 preserved on both sides.
        for m in self.both(b"\x66\x87\xc1", regs):
            self.assertEqual(m.regs[RAX], 0x1122334455663344)
            self.assertEqual(m.regs[RCX], 0xAABBCCDD11227788)
        # 48 87 c1 = xchg rcx, rax: full 64-bit swap.
        for m in self.both(b"\x48\x87\xc1", regs):
            self.assertEqual(m.regs[RAX], 0xAABBCCDD11223344)
            self.assertEqual(m.regs[RCX], PRESET)

    def test_xchg_memory_and_rip_relative(self):
        # 86 01 = xchg byte [rcx], al; 87 41 04 = xchg [rcx+4], eax.
        for runner, scratch in ((run_clap, CLAP.HEAP_BASE), (run_node, NODE.HEAP)):
            mem = {scratch: b"\x5a\x00\x00\x00\x01\x02\x03\x04"}
            m = runner(b"\x86\x01", {RAX: PRESET, RCX: scratch}, mem)
            self.assertEqual(m.regs[RAX], 0x112233445566775A)
            if runner is run_clap:
                self.assertEqual(m.memory.read(scratch, 1), 0x88)
            else:
                self.assertEqual(m.mem[scratch], 0x88)
            m = runner(b"\x87\x41\x04", {RAX: PRESET, RCX: scratch}, mem)
            self.assertEqual(m.regs[RAX], 0x04030201)
            if runner is run_clap:
                self.assertEqual(m.memory.read(scratch + 4, 4), 0x55667788)
            else:
                self.assertEqual(m.rd(scratch + 4, 4), 0x55667788)
            disp = scratch - (CODE + 6)
            m = runner(b"\x86\x05" + struct.pack("<i", disp),
                       {RAX: PRESET}, mem)  # xchg byte [rip+disp], al
            self.assertEqual(m.regs[RAX], 0x112233445566775A)

    def test_xchg_rex_and_high_byte_conventions(self):
        regs = {RAX: PRESET, RCX: 0xAABBCCDD11223344, R9: 0x01020304050607FF}
        # 41 86 c1 = xchg r9b, al; 4c 87 c1 = xchg rcx, r8 (r8 starts 0).
        for m in self.both(b"\x41\x86\xc1", regs):
            self.assertEqual(m.regs[RAX], 0x11223344556677FF)
            self.assertEqual(m.regs[R9], 0x0102030405060788)
        for m in self.both(b"\x4c\x87\xc1", regs):
            self.assertEqual(m.regs[RCX], 0)
            self.assertEqual(m.regs[R8], 0x11223344)
        # 86 c4 = xchg ah, al: the CLI emulator models AH (rax byte 1 is
        # 77h, so al/ah swap to 77h/88h); the clap decoder refuses
        # high-byte registers without REX, as its other byte forms do.
        self.assertEqual(run_node(b"\x86\xc4", regs).regs[RAX],
                         0x1122334455668877)
        with self.assertRaises(CLAP.EvidenceError):
            run_clap(b"\x86\xc4", regs)

    def test_mov_control(self):
        # 88 c1 = mov cl, al still copies without touching rax.
        for m in self.both(b"\x88\xc1", {RAX: PRESET, RCX: 0x44}):
            self.assertEqual(m.regs[RAX], PRESET)
            self.assertEqual(m.regs[RCX], 0x88)


if __name__ == "__main__":
    unittest.main()

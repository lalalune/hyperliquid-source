#!/usr/bin/env python3
"""MOVSX 0F BE/BF in the #115 interpreters.

Neither mid_market_order_builder_115 nor node_runtime_cli_validators_115
decoded 0F BE (movsx r, r/m8) or 0F BF (movsx r, r/m16), although both
decode the zero-extending twins 0F B6/B7 (movzx) with the same ModRM
forms.  MOVSX sign-extends the byte/word source to the destination width
(16 with 66h, 32 by default -- which also zeroes bits 63:32 -- and 64
with REX.W, preserving bits above a 16-bit destination) and leaves every
flag untouched.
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


MID = load("mid_market_order_builder_115")
NODE = load("node_runtime_cli_validators_115")
CODE = 0x1000
RAX, RCX, R8, R9 = 0, 1, 8, 9
PRESET = 0x1122334455667788


class MidImage:
    def __init__(self, code):
        self.blob = bytes(code) + b"\x90" * 16

    def offset(self, va):
        if not CODE <= va < CODE + len(self.blob):
            raise MID.EvidenceError("outside fake image")
        return va - CODE


def run_mid(code, regs=None, mem=None):
    machine = MID.Machine(MidImage(code))
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, raw in (mem or {}).items():
        machine.memory.put_bytes(addr, raw)
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    padded = bytes(code) + b"\x90" * 16
    row = MID.decode(lambda va, n: padded[va - CODE:va - CODE + n], CODE)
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


class MovsxTests(unittest.TestCase):
    def both(self, code, regs=None):
        return run_mid(code, regs), run_node(code, regs)

    def assert_flags_kept(self, machines):
        for m in machines:
            self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_movsx_byte_destination_widths(self):
        regs = {RAX: PRESET, RCX: 0xAABBCCDD11223380}
        # 0f be c1 = movsx eax, cl (cl = 80h): r32 dest zeroes bits 63:32.
        machines = self.both(b"\x0f\xbe\xc1", regs)
        for m in machines:
            self.assertEqual(m.regs[RAX], 0xFFFFFF80)
        self.assert_flags_kept(machines)
        # 48 0f be c1 = movsx rax, cl; 66 0f be c1 = movsx ax, cl (upper kept).
        for m in self.both(b"\x48\x0f\xbe\xc1", regs):
            self.assertEqual(m.regs[RAX], 0xFFFFFFFFFFFFFF80)
        for m in self.both(b"\x66\x0f\xbe\xc1", regs):
            self.assertEqual(m.regs[RAX], 0x112233445566FF80)
        # Positive byte sign-extends to itself at every width.
        regs[RCX] = 0x7F
        for code in (b"\x0f\xbe\xc1", b"\x48\x0f\xbe\xc1"):
            for m in self.both(code, regs):
                self.assertEqual(m.regs[RAX], 0x7F)

    def test_movsx_word_destination_widths(self):
        regs = {RAX: PRESET, RCX: 0xAABBCCDD11228001}
        # 0f bf c1 = movsx eax, cx (cx = 8001h).
        machines = self.both(b"\x0f\xbf\xc1", regs)
        for m in machines:
            self.assertEqual(m.regs[RAX], 0xFFFF8001)
        self.assert_flags_kept(machines)
        for m in self.both(b"\x48\x0f\xbf\xc1", regs):  # movsx rax, cx
            self.assertEqual(m.regs[RAX], 0xFFFFFFFFFFFF8001)
        for m in self.both(b"\x66\x0f\xbf\xc1", regs):  # movsx ax, cx
            self.assertEqual(m.regs[RAX], 0x1122334455668001)
        regs[RCX] = 0x7FFF
        for m in self.both(b"\x48\x0f\xbf\xc1", regs):
            self.assertEqual(m.regs[RAX], 0x7FFF)

    def test_movsx_memory_and_rip_relative(self):
        # 0f be 01 = movsx eax, byte [rcx]; 0f bf 49 02 = movsx ecx, word [rcx+2].
        for runner, scratch in ((run_mid, MID.HEAP_BASE), (run_node, NODE.HEAP)):
            mem = {scratch: b"\x80\x00\x01\x80"}
            m = runner(b"\x0f\xbe\x01", {RAX: PRESET, RCX: scratch}, mem)
            self.assertEqual(m.regs[RAX], 0xFFFFFF80)
            m = runner(b"\x0f\xbf\x49\x02", {RCX: scratch}, mem)
            self.assertEqual(m.regs[RCX], 0xFFFF8001)
            disp = scratch - (CODE + 7)
            m = runner(b"\x0f\xbe\x05" + struct.pack("<i", disp),
                       {RAX: PRESET}, mem)  # movsx eax, byte [rip+disp]
            self.assertEqual(m.regs[RAX], 0xFFFFFF80)

    def test_movsx_rex_and_high_byte_conventions(self):
        regs = {RAX: PRESET, RCX: 0x80, R9: 0x01020304050607FF}
        # 41 0f be c1 = movsx eax, r9b (r9b = ffh); 4c 0f be c1 = movsx r8, cl.
        for m in self.both(b"\x41\x0f\xbe\xc1", regs):
            self.assertEqual(m.regs[RAX], 0xFFFFFFFF)
        for m in self.both(b"\x4c\x0f\xbe\xc1", regs):
            self.assertEqual(m.regs[R8], 0xFFFFFFFFFFFFFF80)
        # 0f be c4 = movsx eax, ah: the CLI emulator models AH (rax byte 1
        # is 77h); the mid-market decoder refuses high-byte registers
        # without REX, exactly as its existing movzx form does.
        self.assertEqual(run_node(b"\x0f\xbe\xc4", regs).regs[RAX], 0x77)
        with self.assertRaises(MID.EvidenceError):
            run_mid(b"\x0f\xbe\xc4", regs)

    def test_movzx_control(self):
        # 0f b6 c1 = movzx eax, cl still zero-extends.
        for m in self.both(b"\x0f\xb6\xc1", {RAX: PRESET, RCX: 0x80}):
            self.assertEqual(m.regs[RAX], 0x80)


if __name__ == "__main__":
    unittest.main()

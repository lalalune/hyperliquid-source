#!/usr/bin/env python3
"""PXOR (66 0F EF) in two #115 tools.

Both interpreters decode and execute 66-prefixed SSE2 ops
(PSUBUSB in hash_quorum_state_wire_115, PADDQ in
hip3_limits_schema_codec_115) plus XORPS/MOVAPS in both, but
PXOR xmm, xmm/m128 fell through to "unsupported opcode 0xfef".
PXOR XORs the full 128-bit source into the destination, leaves
EFLAGS, the source and memory untouched, and faults on an
unaligned m128 source like the sibling SSE2 ops.  The 66h
prefix is mandatory for the xmm form; the unprefixed MMX form
stays refused (these tools keep no mm register state).
"""
import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hash_quorum_state_wire_115"),
           load("hip3_limits_schema_codec_115")]
SRC = struct.pack("<4I", 0x11223344, 0x55667788, 0x99aabbcc, 0xddeeff00)
DST = struct.pack("<4I", 0xffffffff, 0x0f0f0f0f, 0x12345678, 0)
SCRATCH = 0x1000_0000
EXPECT = int.from_bytes(DST, "little") ^ int.from_bytes(SRC, "little")


class Image:
    reloc = {}

    def __init__(self, code):
        self.cache = {}
        self.code = code + b"\xc3" + b"\x90" * 16

    def read(self, va, n):
        return self.code[va - 0x1000:va - 0x1000 + n]


def run(module, code, mem=None):
    machine = module.Machine(Image(code), {})
    machine.xmm[1] = int.from_bytes(DST, "little")
    machine.xmm[2] = int.from_bytes(SRC, "little")
    machine.zf = machine.cf = True
    if mem is not None:
        machine.regs[0] = SCRATCH + mem
        machine.store(SCRATCH + (mem & ~15),
                      int.from_bytes(SRC, "little"), 16)
    machine.run(0x1000)
    return machine


class PxorTest(unittest.TestCase):
    def test_siblings_still_decode(self):
        # XORPS xmm1, xmm1 in both; PSUBUSB / PADDQ per tool.
        for module in MODULES:
            self.assertEqual(run(module, bytes.fromhex("0f57c9")).xmm[1], 0)
        self.assertNotEqual(
            run(MODULES[0], bytes.fromhex("660fd8ca")).xmm[1],
            int.from_bytes(DST, "little"))
        self.assertNotEqual(
            run(MODULES[1], bytes.fromhex("660fd4ca")).xmm[1],
            int.from_bytes(DST, "little"))

    def test_register_form(self):
        for module in MODULES:
            machine = run(module, bytes.fromhex("660fefca"))
            self.assertEqual(machine.xmm[1], EXPECT)
            self.assertEqual(machine.xmm[2], int.from_bytes(SRC, "little"))
            self.assertTrue(machine.zf and machine.cf)

    def test_self_xor_zeroes(self):
        for module in MODULES:
            self.assertEqual(
                run(module, bytes.fromhex("660fefc9")).xmm[1], 0)

    def test_memory_form_and_disp8(self):
        for module in MODULES:
            machine = run(module, bytes.fromhex("660fef08"), mem=0)
            self.assertEqual(machine.xmm[1], EXPECT)
            self.assertEqual(machine.load(SCRATCH, 16),
                             int.from_bytes(SRC, "little"))
            self.assertTrue(machine.zf and machine.cf)
            # pxor xmm1, [rax-8] with rax = SCRATCH+8 via mem offset.
            machine = run(module, bytes.fromhex("660fef48f8"), mem=8)
            self.assertEqual(machine.xmm[1], EXPECT)

    def test_rex_r(self):
        for module in MODULES:
            machine = run(module, bytes.fromhex("66440fefca"))
            # xmm9 starts zeroed, so it ends holding the source.
            self.assertEqual(machine.xmm[9],
                             int.from_bytes(SRC, "little"))
            self.assertEqual(machine.xmm[1], int.from_bytes(DST, "little"))

    def test_unaligned_memory_rejected(self):
        for module in MODULES:
            with self.assertRaises(module.Reject):
                run(module, bytes.fromhex("660fef08"), mem=8)

    def test_mmx_and_rep_forms_rejected(self):
        for module in MODULES:
            for code in ("0fefca", "f2660fefca", "f3660fefca"):
                with self.assertRaises(module.Reject, msg=code):
                    run(module, bytes.fromhex(code))


if __name__ == "__main__":
    unittest.main()

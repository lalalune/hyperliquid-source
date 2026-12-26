#!/usr/bin/env python3
"""PSHUFD (66 0F 70 imm8) in two #115 hip3 tools.

Both interpreters decode and execute 66-prefixed SSE2 packed ops
(PADDQ in hip3_limits_schema_codec_115, PSUBUSB in
hip3_subrecord_helpers_115, XORPS in both), but the SSE2 dword
shuffle PSHUFD fell through to "unsupported opcode 0xf70".
PSHUFD selects result dword k from source dword imm8[2k+1:2k],
leaves EFLAGS and the source untouched, and faults on an
unaligned m128 source like the other legacy-SSE forms here.
Bare 0F 70 is the MMX PSHUFW and F2/F3 0F 70 are
PSHUFLW/PSHUFHW; none of those are this instruction.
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


MODULES = [load("hip3_limits_schema_codec_115"),
           load("hip3_subrecord_helpers_115")]
SRC = struct.pack("<4I", 0x11223344, 0x55667788, 0x99aabbcc, 0xddeeff00)
DST = struct.pack("<4I", 1, 2, 3, 4)
SCRATCH = 0x1000_0000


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


def xb(machine, idx=1):
    return machine.xmm[idx].to_bytes(16, "little")


class PshufdTest(unittest.TestCase):
    def test_sibling_packed_ops_run(self):
        # 66 0f d4 ca = paddq xmm1, xmm2 (limits tool)
        m = run(MODULES[0], bytes([0x66, 0x0F, 0xD4, 0xCA]))
        self.assertEqual(
            xb(m), struct.pack("<2Q", 0x5566778811223344 + 0x0000000200000001,
                               0xddeeff0099aabbcc + 0x0000000400000003))
        # 66 0f d8 ca = psubusb xmm1, xmm2 (subrecord tool)
        m = run(MODULES[1], bytes([0x66, 0x0F, 0xD8, 0xCA]))
        self.assertEqual(xb(m), bytes(12) + b'\x04\x00\x00\x00')
        # 0f 57 c9 = xorps xmm1, xmm1 (both tools)
        for module in MODULES:
            m = run(module, bytes([0x0F, 0x57, 0xC9]))
            self.assertEqual(xb(m), bytes(16), module.__name__)

    def test_register_shuffles(self):
        for module in MODULES:
            # 66 0f 70 ca 1b = pshufd xmm1, xmm2, 0x1b: reverse dwords
            m = run(module, bytes([0x66, 0x0F, 0x70, 0xCA, 0x1B]))
            self.assertEqual(xb(m), struct.pack(
                "<4I", 0xddeeff00, 0x99aabbcc, 0x55667788, 0x11223344),
                module.__name__)
            self.assertEqual((m.zf, m.cf), (True, True), module.__name__)
            self.assertEqual(xb(m, 2), SRC, module.__name__)
            # imm8 0x00 broadcasts dword 0; 0xe4 is the identity
            m = run(module, bytes([0x66, 0x0F, 0x70, 0xCA, 0x00]))
            self.assertEqual(xb(m), SRC[:4] * 4, module.__name__)
            m = run(module, bytes([0x66, 0x0F, 0x70, 0xCA, 0xE4]))
            self.assertEqual(xb(m), SRC, module.__name__)
            # 66 44 0f 70 ca 1b = pshufd xmm9, xmm2, 0x1b (REX.R)
            m = run(module, bytes([0x66, 0x44, 0x0F, 0x70, 0xCA, 0x1B]))
            self.assertEqual(xb(m, 9), struct.pack(
                "<4I", 0xddeeff00, 0x99aabbcc, 0x55667788, 0x11223344),
                module.__name__)
            self.assertEqual(xb(m), DST, module.__name__)

    def test_memory_form_and_alignment(self):
        for module in MODULES:
            # 66 0f 70 08 1b = pshufd xmm1, [rax], 0x1b
            m = run(module, bytes([0x66, 0x0F, 0x70, 0x08, 0x1B]), mem=0)
            self.assertEqual(xb(m), struct.pack(
                "<4I", 0xddeeff00, 0x99aabbcc, 0x55667788, 0x11223344),
                module.__name__)
            with self.assertRaises(module.Reject, msg=module.__name__):
                run(module, bytes([0x66, 0x0F, 0x70, 0x08, 0x1B]), mem=4)

    def test_other_prefixes_refused(self):
        for module in MODULES:
            # bare 0f 70 = pshufw (MMX); f3/f2 0f 70 = pshufhw/pshuflw
            for code in (bytes([0x0F, 0x70, 0xCA, 0x1B]),
                         bytes([0xF3, 0x0F, 0x70, 0xCA, 0x1B]),
                         bytes([0xF2, 0x0F, 0x70, 0xCA, 0x1B])):
                with self.assertRaises(module.Reject, msg=module.__name__):
                    run(module, code)


if __name__ == "__main__":
    unittest.main()

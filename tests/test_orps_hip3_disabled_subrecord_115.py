#!/usr/bin/env python3
"""ORPS (0F 56) in two #115 tools.

Both interpreters decode and execute packed SSE ops (PAND/PCMPEQB
in hip3_disabled_state_codec_115, PSUBUSB/XORPS in
hip3_subrecord_helpers_115, MOVUPS in both), but ORPS fell through
to "unsupported opcode 0xf56".  ORPS bitwise-ORs the full m128 /
xmm source into the destination xmm, leaves EFLAGS and memory
untouched, and faults on an unaligned m128 source like the other
legacy-SSE ops.  It takes no mandatory prefix: the 66h form is
ORPD and F2/F3 forms are #UD, so those stay refused.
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


MODULES = [load("hip3_disabled_state_codec_115"),
           load("hip3_subrecord_helpers_115")]
SRC = struct.pack("<4I", 0x11223344, 0x55667788, 0x99aabbcc, 0xddeeff00)
DST = struct.pack("<4I", 0xf0f0f0f0, 0x0f0f0f0f, 0xaaaaaaaa, 0x55555555)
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


def or_bytes(a, b):
    return bytes(x | y for x, y in zip(a, b))


class OrpsTest(unittest.TestCase):
    def test_sibling_ops_run(self):
        # 66 0f db ca = pand xmm1, xmm2 (hip3-disabled tool)
        m = run(MODULES[0], bytes([0x66, 0x0F, 0xDB, 0xCA]))
        self.assertEqual(xb(m), bytes(x & y for x, y in zip(DST, SRC)))
        # 66 0f d8 ca = psubusb xmm1, xmm2 (hip3-subrecord tool)
        m = run(MODULES[1], bytes([0x66, 0x0F, 0xD8, 0xCA]))
        self.assertEqual(
            xb(m), bytes(max(x - y, 0) for x, y in zip(DST, SRC)))
        for module in MODULES:
            # 0f 10 08 = movups xmm1, [rax]
            m = run(module, bytes([0x0F, 0x10, 0x08]), mem=0)
            self.assertEqual(xb(m), SRC, module.__name__)

    def test_register_form(self):
        for module in MODULES:
            # 0f 56 ca = orps xmm1, xmm2
            m = run(module, bytes([0x0F, 0x56, 0xCA]))
            self.assertEqual(xb(m), or_bytes(DST, SRC), module.__name__)
            self.assertEqual((m.zf, m.cf), (True, True), module.__name__)
            self.assertEqual(xb(m, 2), SRC, module.__name__)
            # self-or is the identity: 0f 56 c9 = orps xmm1, xmm1
            m = run(module, bytes([0x0F, 0x56, 0xC9]))
            self.assertEqual(xb(m), DST, module.__name__)
            # REX.R: 44 0f 56 ca = orps xmm9, xmm2
            m = run(module, bytes([0x44, 0x0F, 0x56, 0xCA]))
            self.assertEqual(xb(m, 9), SRC, module.__name__)
            self.assertEqual(xb(m), DST, module.__name__)
            # REX.B: 41 0f 56 d0 = orps xmm2, xmm8 (xmm8 is zero)
            m = run(module, bytes([0x41, 0x0F, 0x56, 0xD0]))
            self.assertEqual(xb(m, 2), SRC, module.__name__)

    def test_memory_form(self):
        for module in MODULES:
            # 0f 56 08 = orps xmm1, [rax], aligned m128
            m = run(module, bytes([0x0F, 0x56, 0x08]), mem=0)
            self.assertEqual(xb(m), or_bytes(DST, SRC), module.__name__)
            self.assertEqual((m.zf, m.cf), (True, True), module.__name__)
            # memory is untouched
            self.assertEqual(m.load(SCRATCH, 16),
                             int.from_bytes(SRC, "little"),
                             module.__name__)
            # disp8 form: 0f 56 48 10 = orps xmm1, [rax+16]
            machine = module.Machine(
                Image(bytes([0x0F, 0x56, 0x48, 0x10])), {})
            machine.xmm[1] = int.from_bytes(DST, "little")
            machine.regs[0] = SCRATCH
            machine.store(SCRATCH + 16,
                          int.from_bytes(SRC, "little"), 16)
            machine.run(0x1000)
            self.assertEqual(xb(machine), or_bytes(DST, SRC),
                             module.__name__)

    def test_unaligned_rejected(self):
        for module in MODULES:
            with self.assertRaises(module.Reject, msg=module.__name__):
                run(module, bytes([0x0F, 0x56, 0x08]), mem=8)

    def test_prefixed_forms_rejected(self):
        for module in MODULES:
            # 66 0f 56 ca is ORPD, not ORPS; f2/f3 forms are #UD
            for prefix in (0x66, 0xF2, 0xF3):
                with self.assertRaises(module.Reject,
                                       msg=module.__name__):
                    run(module, bytes([prefix, 0x0F, 0x56, 0xCA]))


if __name__ == "__main__":
    unittest.main()

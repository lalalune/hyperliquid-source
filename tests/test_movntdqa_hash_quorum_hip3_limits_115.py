#!/usr/bin/env python3
"""MOVNTDQA (66 0F 38 2A) in two #115 tools.

Both interpreters decode and execute the aligned/unaligned packed
loads MOVAPS (0F 28) and MOVUPS (0F 10) plus 66-prefixed SSE2 ops
(PSUBUSB in hash_quorum_state_wire_115, PADDQ in
hip3_limits_schema_codec_115, XORPS in both), but the SSE4.1
non-temporal aligned load MOVNTDQA fell through to
"unsupported opcode 0xf38".  MOVNTDQA loads the full m128 into
the xmm register, leaves EFLAGS and memory untouched, and
faults on an unaligned source like MOVAPS.  The 66h prefix is
mandatory (bare 0F 38 2A is #UD) and there is no register form.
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


class MovntdqaTest(unittest.TestCase):
    def test_sibling_ops_run(self):
        # 66 0f d8 ca = psubusb xmm1, xmm2 (hash-quorum tool)
        m = run(MODULES[0], bytes([0x66, 0x0F, 0xD8, 0xCA]))
        self.assertEqual(xb(m), bytes(12) + b"\x04\x00\x00\x00")
        # 66 0f d4 ca = paddq xmm1, xmm2 (hip3-limits tool)
        m = run(MODULES[1], bytes([0x66, 0x0F, 0xD4, 0xCA]))
        self.assertEqual(
            xb(m), struct.pack("<2Q", 0x5566778811223344 + 0x0000000200000001,
                               0xddeeff0099aabbcc + 0x0000000400000003))
        for module in MODULES:
            # 0f 57 c9 = xorps xmm1, xmm1; 0f 28 08 = movaps xmm1, [rax]
            m = run(module, bytes([0x0F, 0x57, 0xC9]))
            self.assertEqual(xb(m), bytes(16), module.__name__)
            m = run(module, bytes([0x0F, 0x28, 0x08]), mem=0)
            self.assertEqual(xb(m), SRC, module.__name__)

    def test_aligned_load(self):
        for module in MODULES:
            # 66 0f 38 2a 08 = movntdqa xmm1, [rax]
            m = run(module, bytes([0x66, 0x0F, 0x38, 0x2A, 0x08]), mem=0)
            self.assertEqual(xb(m), SRC, module.__name__)
            self.assertEqual((m.zf, m.cf), (True, True), module.__name__)
            self.assertEqual(xb(m, 2), SRC, module.__name__)
            # memory is untouched: a second load reads the same bytes
            self.assertEqual(m.load(SCRATCH, 16),
                             int.from_bytes(SRC, "little"), module.__name__)
            # 66 44 0f 38 2a 08 = movntdqa xmm9, [rax] (REX.R)
            m = run(module, bytes([0x66, 0x44, 0x0F, 0x38, 0x2A, 0x08]),
                    mem=0)
            self.assertEqual(xb(m, 9), SRC, module.__name__)
            self.assertEqual(xb(m), DST, module.__name__)
            # disp8 form: 66 0f 38 2a 48 10 = movntdqa xmm1, [rax+16]
            machine = module.Machine(
                Image(bytes([0x66, 0x0F, 0x38, 0x2A, 0x48, 0x10])), {})
            machine.regs[0] = SCRATCH
            machine.store(SCRATCH + 16, int.from_bytes(SRC, "little"), 16)
            machine.run(0x1000)
            self.assertEqual(xb(machine), SRC, module.__name__)

    def test_unaligned_rejected(self):
        for module in MODULES:
            with self.assertRaises(module.Reject, msg=module.__name__):
                run(module, bytes([0x66, 0x0F, 0x38, 0x2A, 0x08]), mem=8)

    def test_invalid_forms_rejected(self):
        for module in MODULES:
            # register form 66 0f 38 2a c8 (mod=3) is #UD
            with self.assertRaises(module.Reject, msg=module.__name__):
                run(module, bytes([0x66, 0x0F, 0x38, 0x2A, 0xC8]))
            # bare 0f 38 2a 08 without the mandatory 66h is #UD
            with self.assertRaises(module.Reject, msg=module.__name__):
                run(module, bytes([0x0F, 0x38, 0x2A, 0x08]), mem=0)
            # f2/f3-prefixed forms are not MOVNTDQA
            for prefix in (0xF2, 0xF3):
                with self.assertRaises(module.Reject, msg=module.__name__):
                    run(module, bytes([prefix, 0x0F, 0x38, 0x2A, 0x08]),
                        mem=0)


if __name__ == "__main__":
    unittest.main()

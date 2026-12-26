#!/usr/bin/env python3
"""ADDPD/MULPD/DIVPD (66 0F 58/59/5E) in both hyperliquidity tools.

Both #115 interpreters execute the scalar F2 forms (ADDSD/MULSD)
and the ladder also SUBPD (66 0F 5C), but the packed-double
add/mul/div forms were refused as not modelled.  Each of the two
double lanes is computed independently; an m128 source must be
16-byte aligned, EFLAGS are untouched, division by zero yields
the IEEE inf/NaN lane instead of raising, and the bare/F3 forms
(ADDPS/ADDSS family) are not the packed-double form.
"""
import importlib.util
import math
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hyperliquidity_ladder_115"), load("hyperliquidity_seed_115")]
ENTRY = 0x1000
DEST = struct.pack("<dd", 1.5, -2.25)
SRC = struct.pack("<dd", 0.5, 4.0)
OPS = {0x58: (2.0, 1.75), 0x59: (0.75, -9.0), 0x5E: (3.0, -0.5625)}


class FakeImage:
    def __init__(self, module, code):
        self.module = module
        self.data = code
        self.text_va, self.text_off, self.text_size = ENTRY, 0, len(code)
        self.cache = {}

    def fetch(self, va):
        if va not in self.cache:
            self.cache[va] = self.module.cpu.decode(self.data, va - ENTRY, va)
        return self.cache[va]


def run(module, code, dest=DEST, src=SRC, mem_at=None):
    machine = module.Machine(FakeImage(module, code + b"\xc3"))
    machine.xmm[1] = dest
    machine.xmm[2] = src
    machine.xmm[9] = dest
    machine.flags = [True, False, True, False, True]
    machine.set_reg(4, 0x2000_0000)  # rsp
    machine.store(0x2000_0000, 8, module.cpu.RETURN_MARK)
    if mem_at is not None:
        machine.set_reg(0, mem_at)  # rax
        for i in range(0, 16, 8):
            machine.store(mem_at + i, 8, struct.unpack_from("<Q", src, i)[0])
    try:
        machine.run(ENTRY)
    except module.cpu.Done:
        pass
    return machine


class PackedDoubleTest(unittest.TestCase):
    def test_register_forms(self):
        for module in MODULES:
            for opcode, want in OPS.items():
                # 66 0f 58 ca = addpd xmm1, xmm2
                m = run(module, bytes([0x66, 0x0F, opcode, 0xCA]))
                self.assertEqual(struct.unpack("<dd", m.xmm[1]), want,
                                 (module.__name__, hex(opcode)))
                self.assertEqual(m.flags, [True, False, True, False, True])
                self.assertEqual(m.xmm[2], SRC)  # source intact

    def test_division_by_zero_lanes(self):
        for module in MODULES:
            m = run(module, bytes([0x66, 0x0F, 0x5E, 0xCA]),
                    dest=struct.pack("<dd", 1.0, 0.0),
                    src=struct.pack("<dd", 0.0, 0.0))
            lanes = struct.unpack("<dd", m.xmm[1])
            self.assertEqual(lanes[0], math.inf, module.__name__)
            self.assertTrue(math.isnan(lanes[1]), module.__name__)
            m = run(module, bytes([0x66, 0x0F, 0x5E, 0xCA]),
                    dest=struct.pack("<dd", -1.0, 1.0),
                    src=struct.pack("<dd", 0.0, -0.0))
            self.assertEqual(struct.unpack("<dd", m.xmm[1]),
                             (-math.inf, -math.inf), module.__name__)

    def test_memory_form_and_alignment(self):
        for module in MODULES:
            # 66 0f 59 08 = mulpd xmm1, [rax], rax 16-byte aligned
            m = run(module, bytes([0x66, 0x0F, 0x59, 0x08]),
                    mem_at=0x1000_0000)
            self.assertEqual(struct.unpack("<dd", m.xmm[1]), OPS[0x59],
                             module.__name__)
            with self.assertRaises(Exception):
                run(module, bytes([0x66, 0x0F, 0x59, 0x08]),
                    mem_at=0x1000_0001)

    def test_rex_and_unknown(self):
        for module in MODULES:
            # 66 44 0f 58 ca = addpd xmm9, xmm2 (REX.R)
            m = run(module, bytes([0x66, 0x44, 0x0F, 0x58, 0xCA]))
            self.assertEqual(struct.unpack("<dd", m.xmm[9]), OPS[0x58],
                             module.__name__)
            self.assertEqual(m.xmm[1], DEST, module.__name__)
            m = run(module, bytes([0x66, 0x0F, 0x58, 0xCA]), dest=None)
            self.assertIsNone(m.xmm[1], module.__name__)

    def test_wrong_prefix_refused(self):
        for module in MODULES:
            for opcode in OPS:
                with self.assertRaises(Exception):  # bare = packed single
                    run(module, bytes([0x0F, opcode, 0xCA]))
                with self.assertRaises(Exception):  # F3 = scalar single
                    run(module, bytes([0xF3, 0x0F, opcode, 0xCA]))
                with self.assertRaises(Exception):  # F0 lock is #UD
                    run(module, bytes([0xF0, 0x66, 0x0F, opcode, 0xCA]))


if __name__ == "__main__":
    unittest.main()

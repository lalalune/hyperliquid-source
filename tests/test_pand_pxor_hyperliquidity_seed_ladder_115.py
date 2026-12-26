#!/usr/bin/env python3
"""PAND/PXOR (66 0F DB/EF) in two #115 hyperliquidity tools.

Both interpreters execute the packed-logical siblings POR/PANDN
(ladder) and XORPD/ANDPD/ORPD, but PAND and PXOR fell through to
the shared evaluator's "not modelled" refusal.  The m128 source
must be 16-byte aligned, bare/F2/F3 forms are not the SSE2 form,
and EFLAGS are untouched.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hyperliquidity_seed_115"), load("hyperliquidity_ladder_115")]
DEST = bytes(range(16))
SRC = bytes(0xF0 - i for i in range(16))
MEM = 0x4000


class FakeImage:
    def __init__(self, data):
        self.data = data


def run(module, code, dest=DEST, src=SRC, mem_at=None):
    machine = module.Machine(FakeImage(code))
    machine.xmm[1] = dest
    machine.xmm[2] = src
    machine.flags = [True, False, True, False, True]
    if mem_at is not None:
        machine.set_reg(0, mem_at)  # rax
        for i, b in enumerate(src):
            machine.mem[mem_at + i] = b
    insn = module.cpu.decode(code, 0, 0x1000)
    machine.two_byte(insn, insn.key, 16, 0, 0x1000)
    return machine


class PandPxorTest(unittest.TestCase):
    def test_register_forms(self):
        for module in MODULES:
            for opcode, op in ((0xDB, lambda a, b: a & b), (0xEF, lambda a, b: a ^ b)):
                # 66 0f db/ef ca = pand/pxor xmm1, xmm2
                m = run(module, bytes([0x66, 0x0F, opcode, 0xCA]))
                self.assertEqual(m.xmm[1], bytes(op(a, b) for a, b in zip(DEST, SRC)))
                self.assertEqual(m.flags, [True, False, True, False, True])

    def test_memory_form_and_alignment(self):
        for module in MODULES:
            # 66 0f db 08 = pand xmm1, [rax]
            m = run(module, bytes([0x66, 0x0F, 0xDB, 0x08]), mem_at=MEM)
            self.assertEqual(m.xmm[1], bytes(a & b for a, b in zip(DEST, SRC)))
            with self.assertRaises(Exception):
                run(module, bytes([0x66, 0x0F, 0xDB, 0x08]), mem_at=MEM + 1)

    def test_unknown_and_self(self):
        for module in MODULES:
            m = run(module, bytes([0x66, 0x0F, 0xEF, 0xC9]), dest=None, src=DEST)  # pxor xmm1,xmm1
            self.assertEqual(m.xmm[1], bytes(16))
            m = run(module, bytes([0x66, 0x0F, 0xDB, 0xCA]), dest=None)
            self.assertIsNone(m.xmm[1])

    def test_non_sse2_prefixes_refused(self):
        for module in MODULES:
            for code in (bytes([0x0F, 0xDB, 0xCA]), bytes([0xF2, 0x0F, 0xEF, 0xCA]),
                         bytes([0xF0, 0x66, 0x0F, 0xDB, 0xCA])):
                with self.assertRaises(Exception):
                    run(module, code)


if __name__ == "__main__":
    unittest.main()

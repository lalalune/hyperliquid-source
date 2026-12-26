#!/usr/bin/env python3
"""ANDPS/ANDPD/ORPD (0F 54, 66 0F 54, 66 0F 56) in two #115 tools.

The hash-quorum and hip3-subrecord interpreters refused the packed
logical ops outright ("unsupported opcode 0xf54/0xf56") although
0F 54 /r is ANDPS xmm, xmm/m128, 66 0F 54 /r is ANDPD and
66 0F 56 /r is ORPD: bitwise AND/OR over all 128 bits, with the
legacy-SSE m128 source required to be 16-byte aligned.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hash_quorum_state_wire_115"),
           load("hip3_subrecord_helpers_115")]
VA = 0x1000
A = 0xF0F0F0F0F0F0F0F0FF00FF00FF00FF00
B = 0x0FF00FF00FF00FF00FF00FF00FF00FF0


class Image:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return (self.code + b"\x90" * 16)[va - VA:va - VA + n]


def run(module, hexbytes, xmm0=A, xmm1=B, rcx=0x1000_0000, mem=None):
    code = bytes.fromhex(hexbytes) + b"\xc3"
    image = Image(code)
    ins = module.decode(image, VA)
    machine = module.Machine(image, {})
    machine.xmm[0], machine.xmm[1] = xmm0, xmm1
    machine.regs[1] = rcx
    if mem is not None:
        machine.store(rcx, mem, 16)
    machine.run(VA)
    return ins, machine


class PackedLogical(unittest.TestCase):
    def test_andps_register_form(self):
        for module in MODULES:
            ins, m = run(module, "0f54c1")
            self.assertEqual((ins.op, ins.size, ins.length),
                             ("andps", 16, 3))
            self.assertEqual(m.xmm[0], A & B)

    def test_andpd_and_orpd_66_forms(self):
        for module in MODULES:
            ins, m = run(module, "660f54c1")
            self.assertEqual((ins.op, ins.length), ("andpd", 4))
            self.assertEqual(m.xmm[0], A & B)
            ins, m = run(module, "660f56c1")
            self.assertEqual((ins.op, ins.length), ("orpd", 4))
            self.assertEqual(m.xmm[0], A | B)

    def test_aligned_memory_source(self):
        for module in MODULES:
            ins, m = run(module, "660f5601", mem=B)  # orpd xmm0, [rcx]
            self.assertEqual(m.xmm[0], A | B)

    def test_unaligned_memory_source_rejected(self):
        for module in MODULES:
            with self.assertRaises(module.Reject):
                run(module, "0f5401", rcx=0x1000_0008, mem=B)


if __name__ == "__main__":
    unittest.main()

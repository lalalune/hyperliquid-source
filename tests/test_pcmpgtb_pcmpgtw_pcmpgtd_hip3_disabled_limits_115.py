#!/usr/bin/env python3
"""PCMPGTB/W/D (66 0F 64/65/66) in two #115 hip3 tools.

Both interpreters decode the SSE2 siblings PADDQ (66 0F D4, both) and
PCMPEQB/PAND (disabled-state codec), but the signed packed
greater-than forms fell through to "unsupported opcode".  Each lane
yields all-ones when the signed destination lane exceeds the signed
source lane, else zero; EFLAGS are untouched, an m128 source must be
16-byte aligned, and the bare (MMX) form is not the SSE2 form.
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


MODULES = [load("hip3_disabled_state_codec_115"),
           load("hip3_limits_schema_codec_115")]
ENTRY = 0x1000
# Signed lanes: dest vs src mixes greater / equal / less, incl. the
# most-negative value (signed, so -128 is not greater than 127).
DEST = bytes([0x7F, 0x80, 0x00, 0xFF, 0x05, 0x05, 0x80, 0x7F,
              0x01, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x80, 0x00])
SRC = bytes([0x01, 0x7F, 0x00, 0xFE, 0x05, 0x06, 0xFF, 0x80,
             0xFF, 0x01, 0x00, 0x00, 0xFF, 0xFF, 0x7F, 0xFF])


def expected(size):
    out = bytearray()
    for at in range(0, 16, size):
        d = int.from_bytes(DEST[at:at + size], "little", signed=True)
        s = int.from_bytes(SRC[at:at + size], "little", signed=True)
        out += b"\xff" * size if d > s else b"\x00" * size
    return int.from_bytes(out, "little")


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}

    def read(self, va, n):
        chunk = self.code[va - ENTRY:va - ENTRY + n]
        return chunk + b"\x90" * (n - len(chunk))


def run(module, code, mem_at=None):
    machine = module.Machine(FakeImage(code + b"\xc3"), {})
    machine.xmm[1] = int.from_bytes(DEST, "little")
    machine.xmm[2] = int.from_bytes(SRC, "little")
    machine.zf = machine.cf = True
    if hasattr(machine, "sf"):
        machine.sf = machine.of = True
    if mem_at is not None:
        machine.regs[0] = mem_at  # rax
        machine.store(mem_at, int.from_bytes(SRC, "little"), 16)
    machine.run(ENTRY)
    return machine


class PcmpgtTest(unittest.TestCase):
    def test_register_forms(self):
        for module in MODULES:
            for opcode, size in ((0x64, 1), (0x65, 2), (0x66, 4)):
                # 66 0f 64/65/66 ca = pcmpgtb/w/d xmm1, xmm2
                m = run(module, bytes([0x66, 0x0F, opcode, 0xCA]))
                self.assertEqual(m.xmm[1], expected(size), module.__name__)
                self.assertTrue(m.zf and m.cf)  # EFLAGS untouched

    def test_memory_form_and_alignment(self):
        for module in MODULES:
            # 66 0f 66 08 = pcmpgtd xmm1, [rax], rax 16-byte aligned
            m = run(module, bytes([0x66, 0x0F, 0x66, 0x08]),
                    mem_at=0x1000_0000)
            self.assertEqual(m.xmm[1], expected(4), module.__name__)
            with self.assertRaises(Exception):
                run(module, bytes([0x66, 0x0F, 0x66, 0x08]),
                    mem_at=0x1000_0001)

    def test_self_and_rex(self):
        for module in MODULES:
            # 66 0f 64 c9 = pcmpgtb xmm1, xmm1: nothing exceeds itself
            m = run(module, bytes([0x66, 0x0F, 0x64, 0xC9]))
            self.assertEqual(m.xmm[1], 0, module.__name__)
            # 66 44 0f 65 ca = pcmpgtw xmm9, xmm2 (REX.R); dest starts 0
            m = run(module, bytes([0x66, 0x44, 0x0F, 0x65, 0xCA]))
            zero_dest = bytearray()
            for at in range(0, 16, 2):
                s = int.from_bytes(SRC[at:at + 2], "little", signed=True)
                zero_dest += b"\xff\xff" if 0 > s else b"\x00\x00"
            self.assertEqual(m.xmm[9],
                             int.from_bytes(zero_dest, "little"),
                             module.__name__)

    def test_bare_form_refused(self):
        for module in MODULES:
            # 0f 64 ca without 66h is the MMX form, not SSE2;
            # F2/F3-prefixed forms are not PCMPGT either
            for code in (bytes([0x0F, 0x64, 0xCA]),
                         bytes([0xF2, 0x0F, 0x65, 0xCA]),
                         bytes([0xF3, 0x0F, 0x66, 0xCA])):
                with self.assertRaises(Exception):
                    run(module, code)


if __name__ == "__main__":
    unittest.main()

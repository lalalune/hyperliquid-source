#!/usr/bin/env python3
"""PSRLW/D/Q, PSRAW/D, PSLLW/D/Q (66 0F D1/D2/D3/E1/E2/F1/F2/F3).

Both #115 hip3 interpreters decode the SSE2 sibling PADDQ
(66 0F D4; the disabled-state codec also PCMPEQB/PAND), but the
packed variable shifts fell through to "unsupported opcode".
The count is the low 64 bits of the source; a count at or past
the lane width zeroes logical/left lanes and sign-fills
arithmetic lanes.  EFLAGS are untouched, an m128 source must be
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
# Mixed-sign lanes at every width.
DEST = int.from_bytes(bytes([
    0x00, 0x80, 0xFF, 0x7F, 0x01, 0x00, 0x00, 0xFF,
    0x34, 0x12, 0x00, 0x80, 0xFF, 0xFF, 0xFF, 0x7F]), "little")
OPS = {0xD1: ("psrl", 2), 0xD2: ("psrl", 4), 0xD3: ("psrl", 8),
       0xE1: ("psra", 2), 0xE2: ("psra", 4),
       0xF1: ("psll", 2), 0xF2: ("psll", 4), 0xF3: ("psll", 8)}


def expected(opcode, count):
    kind, size = OPS[opcode]
    bits = 8 * size
    out = 0
    for at in range(0, 16, size):
        lane = (DEST >> (8 * at)) & ((1 << bits) - 1)
        if kind == "psra":
            signed = lane - (1 << bits) if lane >> (bits - 1) else lane
            lane = (signed >> count) & ((1 << bits) - 1) if count < bits \
                else (1 << bits) - 1 if signed < 0 else 0
        elif count >= bits:
            lane = 0
        elif kind == "psrl":
            lane >>= count
        else:
            lane = (lane << count) & ((1 << bits) - 1)
        out |= lane << (8 * at)
    return out


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}

    def read(self, va, n):
        chunk = self.code[va - ENTRY:va - ENTRY + n]
        return chunk + b"\x90" * (n - len(chunk))


def run(module, code, count=3, mem_at=None):
    machine = module.Machine(FakeImage(code + b"\xc3"), {})
    machine.xmm[1] = DEST
    machine.xmm[2] = count | (0xDEAD << 64)  # high half must be ignored
    machine.zf = machine.cf = True
    if hasattr(machine, "sf"):
        machine.sf = machine.of = True
    if mem_at is not None:
        machine.regs[0] = mem_at  # rax
        machine.store(mem_at, count, 16)
    machine.run(ENTRY)
    return machine


class PackedShiftTest(unittest.TestCase):
    def test_register_forms(self):
        for module in MODULES:
            for opcode in OPS:
                # 66 0f d1 ca = psrlw xmm1, xmm2 (count 3)
                m = run(module, bytes([0x66, 0x0F, opcode, 0xCA]))
                self.assertEqual(m.xmm[1], expected(opcode, 3),
                                 (module.__name__, hex(opcode)))
                self.assertTrue(m.zf and m.cf)  # EFLAGS untouched
                self.assertEqual(m.xmm[2] >> 64, 0xDEAD)  # source intact

    def test_overshift_and_zero(self):
        for module in MODULES:
            for opcode in OPS:
                m = run(module, bytes([0x66, 0x0F, opcode, 0xCA]), count=64)
                self.assertEqual(m.xmm[1], expected(opcode, 64),
                                 (module.__name__, hex(opcode)))
                m = run(module, bytes([0x66, 0x0F, opcode, 0xCA]), count=0)
                self.assertEqual(m.xmm[1], DEST, module.__name__)

    def test_memory_form_and_alignment(self):
        for module in MODULES:
            # 66 0f e2 08 = psrad xmm1, [rax], rax 16-byte aligned
            m = run(module, bytes([0x66, 0x0F, 0xE2, 0x08]),
                    mem_at=0x1000_0000)
            self.assertEqual(m.xmm[1], expected(0xE2, 3), module.__name__)
            with self.assertRaises(Exception):
                run(module, bytes([0x66, 0x0F, 0xE2, 0x08]),
                    mem_at=0x1000_0001)

    def test_self_and_rex(self):
        for module in MODULES:
            # 66 44 0f f1 ca = psllw xmm9, xmm2 (REX.R); dest starts 0
            m = run(module, bytes([0x66, 0x44, 0x0F, 0xF1, 0xCA]))
            self.assertEqual(m.xmm[9], 0, module.__name__)
            self.assertEqual(m.xmm[1], DEST, module.__name__)

    def test_bare_form_refused(self):
        for module in MODULES:
            # 0f d1 ca without 66h is the MMX form, not SSE2;
            # F2/F3-prefixed forms are not packed shifts either
            for code in (bytes([0x0F, 0xD1, 0xCA]),
                         bytes([0xF2, 0x0F, 0xE1, 0xCA]),
                         bytes([0xF3, 0x0F, 0xF2, 0xCA])):
                with self.assertRaises(Exception):
                    run(module, code)


if __name__ == "__main__":
    unittest.main()

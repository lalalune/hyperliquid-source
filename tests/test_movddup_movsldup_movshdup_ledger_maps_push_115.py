#!/usr/bin/env python3
"""MOVDDUP/MOVSLDUP/MOVSHDUP (F2/F3 0F 12/16) in two #115 ledger tools.

Both interpreters decode the packed shuffle siblings UNPCKLPS
(0F 14) and UNPCKHPD (66 0F 15), but the SSE3 duplicate ops fell
through to "unlisted opcode". MOVDDUP duplicates the low qword,
MOVSLDUP duplicates each even dword, MOVSHDUP each odd dword;
EFLAGS are untouched and the memory forms need no 16-byte
alignment (m64 for MOVDDUP, m128 for the single-precision pair).
The bare forms are MOVLPS/MOVHLPS and MOVHPS/MOVLHPS, and the
66-prefixed forms are not these instructions.
"""
import importlib.util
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


MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
SRC = struct.pack("<4I", 0x11223344, 0x55667788, 0x99aabbcc, 0xddeeff00)
DST = struct.pack("<4I", 1, 2, 3, 4)


def run(module, code, dst=DST, src=SRC, mem=0):
    insn = module.decode_one(code + b"\x90" * 16, 0, 0x1000)
    machine = module.Machine(None, [insn])
    machine.xmm[1] = [int.from_bytes(dst[:8], "little"),
                      int.from_bytes(dst[8:], "little")]
    machine.xmm[2] = [int.from_bytes(src[:8], "little"),
                      int.from_bytes(src[8:], "little")]
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    if mem:
        arena = machine.arena(64, strict=False)
        machine.regs[0] = arena.base + mem
        for i in range(0, 16, 8):
            machine.store(arena.base + mem + i, 8,
                          int.from_bytes(src[i:i + 8], "little"))
    machine.do_sse(insn)
    return machine


def xb(machine, idx=1):
    return (machine.xmm[idx][0].to_bytes(8, "little")
            + machine.xmm[idx][1].to_bytes(8, "little"))


class DuplicateTest(unittest.TestCase):
    def test_sibling_unpck_runs(self):
        for module in MODULES:
            m = run(module, bytes([0x66, 0x0F, 0x15, 0xCA]))  # unpckhpd
            self.assertEqual(xb(m), DST[8:] + SRC[8:], module.__name__)

    def test_register_forms(self):
        for module in MODULES:
            # f2 0f 12 ca = movddup xmm1, xmm2: low qword twice
            m = run(module, bytes([0xF2, 0x0F, 0x12, 0xCA]))
            self.assertEqual(xb(m), SRC[:8] + SRC[:8], module.__name__)
            self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                             (True, True, True, False, False))
            self.assertEqual(xb(m, 2), SRC)  # source intact
            # f3 0f 12 ca = movsldup xmm1, xmm2: even dwords doubled
            m = run(module, bytes([0xF3, 0x0F, 0x12, 0xCA]))
            self.assertEqual(xb(m), struct.pack(
                "<4I", 0x11223344, 0x11223344, 0x99aabbcc, 0x99aabbcc),
                module.__name__)
            # f3 0f 16 ca = movshdup xmm1, xmm2: odd dwords doubled
            m = run(module, bytes([0xF3, 0x0F, 0x16, 0xCA]))
            self.assertEqual(xb(m), struct.pack(
                "<4I", 0x55667788, 0x55667788, 0xddeeff00, 0xddeeff00),
                module.__name__)

    def test_memory_self_and_rex_r(self):
        for module in MODULES:
            # f2 0f 12 08 = movddup xmm1, [rax] (m64, unaligned ok)
            m = run(module, bytes([0xF2, 0x0F, 0x12, 0x08]), mem=4)
            self.assertEqual(xb(m), SRC[:8] + SRC[:8], module.__name__)
            # f3 0f 12 08 = movsldup xmm1, [rax] (m128, unaligned ok)
            m = run(module, bytes([0xF3, 0x0F, 0x12, 0x08]), mem=4)
            self.assertEqual(xb(m), struct.pack(
                "<4I", 0x11223344, 0x11223344, 0x99aabbcc, 0x99aabbcc),
                module.__name__)
            # f3 0f 16 c9 = movshdup xmm1, xmm1
            m = run(module, bytes([0xF3, 0x0F, 0x16, 0xC9]), src=DST)
            self.assertEqual(xb(m), struct.pack("<4I", 2, 2, 4, 4),
                             module.__name__)
            # f2 44 0f 12 ca = movddup xmm9, xmm2 (REX.R)
            m = run(module, bytes([0xF2, 0x44, 0x0F, 0x12, 0xCA]))
            self.assertEqual(xb(m, 9), SRC[:8] + SRC[:8], module.__name__)
            self.assertEqual(xb(m), DST, module.__name__)

    def test_non_sse3_prefixes_refused(self):
        for module in MODULES:
            for opcode in (0x12, 0x16):
                for prefix in (b"", b"\x66"):
                    with self.assertRaises(Exception):
                        run(module, prefix + bytes([0x0F, opcode, 0xCA]))
            # f2 0f 16 is not an instruction either
            with self.assertRaises(Exception):
                run(module, bytes([0xF2, 0x0F, 0x16, 0xCA]))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""PMULUDQ (66 0F F4) in the chrono-parse-internal and
chrono-scan-family x86 interpreters (node #115): unsigned 32x32->64
multiply of dword lanes 0 and 2 into the two 64-bit halves."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import bole_rate115 as cpu  # noqa: E402
import chrono_parse_internal_115 as parse_internal  # noqa: E402
import chrono_scan_family_115 as scan_family  # noqa: E402

CODE = 0x100000
# dword lanes 1 and 3 are ignored by PMULUDQ
DEST = 0xBBBBBBBB00000002_AAAAAAAAFFFFFFFF
SRC = 0xDDDDDDDD00000003_CCCCCCCC00000002
RESULT = 0x0000000000000006_00000001FFFFFFFE
MODULES = (parse_internal, scan_family)


class Image:
    def __init__(self, code):
        self.blob = code + b'\xc3' + bytes(64)

    def offset(self, va):
        return va - CODE


def decode(code, va=CODE):
    return cpu.decode(lambda v, n: (code + b'\x90' * 16)[:n], va)


def run(mod, code, xmm=None, regs=None, va=CODE, mem=None):
    row = decode(code, va)
    m = mod.Machine(Image(code))
    for r, v in (xmm or {}).items():
        m.xmm[r] = v
    for r, v in (regs or {}).items():
        m.regs[r] = v
    if mem is not None:
        m.memory.write(cpu.HEAP_BASE, 16, mem)
    m.zf = m.sf = m.cf = m.of = m.pf = True
    nxt = m.step(row)
    return m, row, nxt


class PmuludqTest(unittest.TestCase):
    def test_register(self):
        # 66 0f f4 c8 : pmuludq xmm1, xmm0
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('660ff4c8'),
                                  xmm={1: DEST, 0: SRC})
                self.assertEqual(row.op, 'pmuludq')
                self.assertEqual(nxt, CODE + 4)
                self.assertEqual(m.xmm[1], RESULT)
                self.assertEqual(m.xmm[0], SRC)
                self.assertTrue(m.zf and m.sf and m.cf and m.of and m.pf)

    def test_memory_sib(self):
        # 66 0f f4 0c 08 : pmuludq xmm1, [rax+rcx]
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('660ff40c08'),
                                  xmm={1: DEST},
                                  regs={0: cpu.HEAP_BASE - 0x20, 1: 0x20},
                                  mem=SRC)
                self.assertEqual(m.xmm[1], RESULT)
                self.assertEqual(nxt, CODE + 5)

    def test_rex_r_b(self):
        # 66 45 0f f4 c8 : pmuludq xmm9, xmm8
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('66450ff4c8'),
                                  xmm={9: DEST, 8: SRC})
                self.assertEqual(m.xmm[9], RESULT)
                self.assertEqual(nxt, CODE + 5)

    def test_rip_relative(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                va = cpu.HEAP_BASE - 0x1000
                disp = cpu.HEAP_BASE - (va + 8)
                code = bytes.fromhex('660ff40d') + disp.to_bytes(4, 'little', signed=True)
                m, row, nxt = run(mod, code, xmm={1: DEST}, va=va, mem=SRC)
                self.assertEqual(m.xmm[1], RESULT)
                self.assertEqual(nxt, va + 8)

    def test_unaligned_memory_rejected(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.Halt):
                    run(mod, bytes.fromhex('660ff408'),
                        xmm={1: DEST}, regs={0: cpu.HEAP_BASE + 8}, mem=SRC)

    def test_bare_and_rep_prefixes_rejected(self):
        # bare 0f f4 is PMULUDQ (MM); f2/f3 forms are invalid
        for hexcode in ('0ff4c8', 'f20ff4c8', 'f30ff4c8', 'f3660ff4c8', '66f30ff4c8'):
            with self.subTest(code=hexcode):
                with self.assertRaises(cpu.EvidenceError):
                    decode(bytes.fromhex(hexcode))


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""MOVNTDQ (66 0F E7) in the chrono-rfc2822-parse and
chrono-tz-offset x86 interpreters (node #115): non-temporal store of
an xmm register to an aligned m128 destination."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import bole_rate115 as cpu  # noqa: E402
import chrono_rfc2822_parse_115 as rfc  # noqa: E402
import chrono_tz_offset_115 as tz  # noqa: E402

CODE = 0x100000
VALUE = 0x112233445566778899AABBCCDDEEFF00
MODULES = (rfc, tz)


class Image:
    def __init__(self, code):
        self.blob = code + b'\xc3' + bytes(64)

    def offset(self, va):
        return va - CODE


def decode(code, va=CODE):
    return cpu.decode(lambda v, n: (code + b'\x90' * 16)[:n], va)


def run(mod, code, xmm=None, regs=None, va=CODE):
    row = decode(code, va)
    m = mod.Machine(Image(code))
    for r, v in (xmm or {}).items():
        m.xmm[r] = v
    for r, v in (regs or {}).items():
        m.regs[r] = v
    m.zf = m.sf = m.cf = m.of = m.pf = True
    nxt = m.step(row)
    return m, row, nxt


class MovntdqTest(unittest.TestCase):
    def test_store_aligned(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('660fe708'),
                                  xmm={1: VALUE}, regs={0: cpu.HEAP_BASE})
                self.assertEqual(row.op, 'movntdq')
                self.assertEqual(nxt, CODE + 4)
                self.assertEqual(m.memory.read(cpu.HEAP_BASE, 16), VALUE)
                self.assertEqual(m.xmm[1], VALUE)
                self.assertTrue(m.zf and m.sf and m.cf and m.of and m.pf)

    def test_rex_r_and_sib(self):
        # 66 4c 0f e7 0c 08 : movntdq [rax+rcx], xmm9
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('664c0fe70c08'),
                                  xmm={9: VALUE},
                                  regs={0: cpu.HEAP_BASE, 1: 0x20})
                self.assertEqual(m.memory.read(cpu.HEAP_BASE + 0x20, 16), VALUE)
                self.assertEqual(nxt, CODE + 6)

    def test_rip_relative(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                va = cpu.HEAP_BASE - 0x1000
                disp = cpu.HEAP_BASE - (va + 8)
                code = bytes.fromhex('660fe705') + disp.to_bytes(4, 'little', signed=True)
                m, row, nxt = run(mod, code, xmm={0: VALUE}, va=va)
                self.assertEqual(m.memory.read(cpu.HEAP_BASE, 16), VALUE)
                self.assertEqual(nxt, va + 8)

    def test_unaligned_rejected(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.Halt):
                    run(mod, bytes.fromhex('660fe708'),
                        xmm={1: VALUE}, regs={0: cpu.HEAP_BASE + 8})

    def test_register_operand_rejected(self):
        # 66 0f e7 c8 : mod=3 is #UD for MOVNTDQ
        with self.assertRaises(cpu.EvidenceError):
            decode(bytes.fromhex('660fe7c8'))

    def test_bare_and_rep_prefixes_rejected(self):
        # bare 0f e7 is MOVNTQ (MM); f2/f3 forms are invalid
        for hexcode in ('0fe708', 'f20fe708', 'f30fe708', 'f3660fe708', '66f30fe708'):
            with self.subTest(code=hexcode):
                with self.assertRaises(cpu.EvidenceError):
                    decode(bytes.fromhex(hexcode))


if __name__ == '__main__':
    unittest.main()

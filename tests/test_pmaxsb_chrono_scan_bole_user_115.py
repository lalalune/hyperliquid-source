#!/usr/bin/env python3
"""PMAXSB (66 0F 38 3C) in the chrono-scan-family and bole-user-reply x86
interpreters (node #115): signed packed byte maximum."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import bole_user_reply115 as bole  # noqa: E402
import chrono_scan_family_115 as chrono  # noqa: E402

CODE = 0x100000
# lanes: 127+1 sat 127, -128 + -1 sat -128, 100+50 sat 127, -100 + -50 sat -128,
# 10 + -3 = 7, -10 + 3 = -7, 0+0, 127 + -128 = -1, rest 1+2=3
A = bytes([127, 0x80, 100, 0x9C, 10, 0xF6, 0, 127] + [1] * 8)
B = bytes([1, 0xFF, 50, 0xCE, 0xFD, 3, 0, 0x80] + [2] * 8)
WANT = bytes([127, 0xFF, 100, 0xCE, 10, 3, 0, 127] + [2] * 8)
A_INT = int.from_bytes(A, 'little')
B_INT = int.from_bytes(B, 'little')
WANT_INT = int.from_bytes(WANT, 'little')


class Image:
    def __init__(self, code):
        self.blob = code + b'\xc3' + bytes(64)

    def offset(self, va):
        return va - CODE


def run_chrono(code, xmm=None, regs=None, heap=()):
    m = chrono.Machine(Image(code))
    for r, v in (xmm or {}).items():
        m.xmm[r] = v
    for at, data in heap:
        m.memory.put_bytes(at, data)
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.run(CODE, regs or {})
    return m


def run_bole(code, xmm=None, regs=None, heap=()):
    m = bole.UserMachine(Image(code))
    for r, v in (xmm or {}).items():
        m.xmm[r] = v
    for at, data in heap:
        m.memory.put_bytes(at, data)
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.run(CODE, regs or {})
    return m


class PmaxsbTest(unittest.TestCase):
    def both(self, code, xmm, want=WANT_INT, want_reg=1, regs=None):
        for run in (run_chrono, run_bole):
            m = run(code, xmm, regs)
            self.assertEqual(m.xmm[want_reg], want)
            self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf), (True,) * 5)

    def test_register_signed_max(self):
        self.both(bytes.fromhex('660f383cca'), {1: A_INT, 2: B_INT})

    def test_rex_r_b(self):
        # 66 45 0f ec ca: pmaxsb xmm9, xmm10
        self.both(bytes.fromhex('66450f383cca'), {9: A_INT, 10: B_INT}, want_reg=9)

    def test_memory_unaligned_and_sib(self):
        for run, heap_base in ((run_chrono, chrono.cpu.HEAP_BASE),
                               (run_bole, bole.HEAP_BASE)):
            at = heap_base + 0x103
            m = run(bytes.fromhex('660f383c08'), {1: A_INT}, {0: at},
                    heap=[(at, B)])
            self.assertEqual(m.xmm[1], WANT_INT)
            m = run(bytes.fromhex('660f383c0c48'), {1: A_INT},
                    {0: at - 4, 1: 2}, heap=[(at, B)])
            self.assertEqual(m.xmm[1], WANT_INT)

    def test_disp8(self):
        # paddsb xmm1, [rip+1] lands on the ret byte appended by Image,
        # so store B there through the heap instead via a disp8 form:
        # 66 0f ec 40 03 = pmaxsb xmm0, [rax+3]
        for run, heap_base in ((run_chrono, chrono.cpu.HEAP_BASE),
                               (run_bole, bole.HEAP_BASE)):
            at = heap_base + 0x200
            m = run(bytes.fromhex('660f383c4003'), {0: A_INT}, {0: at - 3},
                    heap=[(at, B)])
            self.assertEqual(m.xmm[0], WANT_INT)

    def test_mmx_and_f2_f3_rejected(self):
        for code in ('0f383cca', 'f20f383cca', 'f30f383cca'):
            with self.assertRaises(Exception):
                run_chrono(bytes.fromhex(code), {1: A_INT, 2: B_INT})
            with self.assertRaises(Exception):
                run_bole(bytes.fromhex(code), {1: A_INT, 2: B_INT})


if __name__ == '__main__':
    unittest.main()

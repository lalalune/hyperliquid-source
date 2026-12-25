#!/usr/bin/env python3
"""PSUBQ (66 0F FB) in the bloom-legacy-probe and bole-reserve-reply x86
interpreters (node #115): packed qword subtract, wrapping per 64-bit lane."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import bloom_legacy_probe115 as bloom  # noqa: E402
import bole_reserve_reply115 as bole  # noqa: E402

CODE = 0x100000
A = 5 | (7 << 64)
B = 2 | (3 << 64)
WANT = 3 | (4 << 64)
TOP = (1 << 64) - 1


class BloomImage:
    relative = {}

    def __init__(self, code, mem=()):
        self.codeb = code
        self.mem = dict(mem)

    def code(self, va, n):
        return (self.codeb + b'\x90' * 16)[:n]

    def read(self, va, n):
        out = bytearray()
        for k in range(n):
            out.append(self.mem.get(va + k, 0))
        return bytes(out)


class BoleImage:
    def __init__(self, code):
        self.blob = code + b'\xc3' + bytes(64)

    def offset(self, va):
        return va - CODE


def run_bloom(code, xmm=None, regs=None, mem=()):
    m = bloom.Machine(BloomImage(code, mem))
    for r, v in (xmm or {}).items():
        m.xmm[r] = v
    for r, v in (regs or {}).items():
        m.regs[r] = v
    m.zf = m.sf = m.cf = m.pf = True
    m.step(CODE)
    return m


def run_bole(code, xmm=None, regs=None, heap=()):
    m = bole.ReplyMachine(BoleImage(code))
    for r, v in (xmm or {}).items():
        m.xmm[r] = v
    for at, data in heap:
        m.memory.put_bytes(at, data)
    m.cf = m.zf = m.sf = m.of = m.pf = True
    m.run(CODE, regs or {})
    return m


class PsubqTest(unittest.TestCase):
    def both(self, code, xmm, want, want_reg=1, regs=None):
        m = run_bloom(code, xmm, regs)
        self.assertEqual(m.xmm[want_reg], want)
        self.assertEqual((m.zf, m.sf, m.cf, m.pf), (True,) * 4)
        m = run_bole(code, xmm, regs)
        self.assertEqual(m.xmm[want_reg], want)
        self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf), (True,) * 5)

    def test_register(self):
        self.both(bytes.fromhex('660ffbca'), {1: A, 2: B}, WANT)

    def test_wrap_per_lane(self):
        # Borrow must not cross the 64-bit lane boundary.
        self.both(bytes.fromhex('660ffbca'), {1: 0, 2: 1 | (1 << 64)},
                  TOP | (TOP << 64))
        self.both(bytes.fromhex('660ffbca'), {1: TOP | (0 << 64), 2: TOP | (TOP << 64)},
                  0 | (1 << 64))

    def test_rex_r_b(self):
        # 66 45 0f fb ca: psubq xmm9, xmm10
        self.both(bytes.fromhex('66450ffbca'), {9: A, 10: B}, WANT, want_reg=9)

    def test_memory_unaligned(self):
        # 66 0f fb 08: psubq xmm1, [rax]
        src = 0x200003
        mem = [(src + k, b) for k, b in enumerate(struct.pack('<QQ', 2, 3))]
        m = run_bloom(bytes.fromhex('660ffb08'), {1: A}, {0: src}, mem)
        self.assertEqual(m.xmm[1], WANT)
        heap_at = bole.HEAP_BASE + 0x103
        m = run_bole(bytes.fromhex('660ffb08'), {1: A}, {0: heap_at},
                     heap=[(heap_at, struct.pack('<QQ', 2, 3))])
        self.assertEqual(m.xmm[1], WANT)

    def test_rip_relative_and_sib(self):
        code = bytes.fromhex('660ffb0d00000000')  # psubq xmm1, [rip+0]
        at = CODE + len(code)
        mem = [(at + k, b) for k, b in enumerate(struct.pack('<QQ', 2, 3))]
        self.assertEqual(run_bloom(code, {1: A}, mem=mem).xmm[1], WANT)
        # bole image appends a ret byte, shifting the rip target by one.
        code = bytes.fromhex('660ffb0d01000000')
        heap_at = bole.HEAP_BASE + 0x200
        m = run_bole(bytes.fromhex('660ffb0c48'), {1: A},
                     {0: heap_at - 4, 1: 2},
                     heap=[(heap_at, struct.pack('<QQ', 2, 3))])
        self.assertEqual(m.xmm[1], WANT)

    def test_mmx_and_f2_f3_rejected(self):
        for code in ('0ffbca', 'f20ffbca', 'f30ffbca', '660ff2ca'):
            with self.assertRaises(Exception):
                run_bloom(bytes.fromhex(code), {1: A, 2: B})
            with self.assertRaises(Exception):
                run_bole(bytes.fromhex(code), {1: A, 2: B})


if __name__ == '__main__':
    unittest.main()

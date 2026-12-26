#!/usr/bin/env python3
"""PSRAD (66 0F E2) in the action-tag-tables and action-wire-error-display
x86 interpreters (node #115): packed signed dwords shifted arithmetically
right by the count in the source low 64 bits."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import action_tag_tables_115 as tag  # noqa: E402
import action_wire_error_display_115 as err  # noqa: E402

CODE = 0x100000
SRC = 0x20000003  # deliberately unaligned m128 source
LANES = (0x80000000, 0x7FFFFFFF, 0xFFFFFFF0, 0x40000000)
A = sum(v << (32 * k) for k, v in enumerate(LANES))


def want(count):
    out = 0
    for k, v in enumerate(LANES):
        s = v - (1 << 32) if v >> 31 else v
        r = (s >> count) & 0xFFFFFFFF if count <= 31 else (0xFFFFFFFF if s < 0 else 0)
        out |= r << (32 * k)
    return out


class FakeImage:
    def __init__(self, code, extra=()):
        self.regions = [(CODE, code)] + list(extra)
        self.cache = {}

    def byte(self, va):
        return self.read(va, 1)[0]

    def read(self, va, n):
        out = bytearray()
        for k in range(n):
            for base, blob in self.regions:
                if base <= va + k < base + len(blob):
                    out.append(blob[va + k - base])
                    break
            else:
                out.append(0x90)
        return bytes(out)


def run_tag(code, xmm=None, regs=None, mem=()):
    emu = tag.Emu(tag.Mem(FakeImage(code, mem)))
    emu.rip = CODE
    for r, v in (xmm or {}).items():
        emu.xmm[r] = v
    for r, v in (regs or {}).items():
        emu.r[r] = v
    emu.cf = emu.zf = emu.sf = emu.of = 1
    emu.step()
    return emu


def run_err(code, xmm=None, regs=None, mem=(), payload=None):
    m = err.Machine(FakeImage(code + b'\xc3', mem), payload or bytes(0x200))
    for r, v in (xmm or {}).items():
        m.xmms[r] = v
    for r, v in (regs or {}).items():
        m.r[r] = v
    m.run(CODE)
    return m


class PsradTest(unittest.TestCase):
    def both(self, code, xmm, count, want_reg=1, regs=None, mem=()):
        emu = run_tag(code, xmm, regs, mem)
        self.assertEqual(emu.xmm[want_reg], want(count))
        self.assertEqual((emu.cf, emu.zf, emu.sf, emu.of), (1, 1, 1, 1))
        m = run_err(code, xmm, regs, mem)
        self.assertEqual(m.xmms[want_reg], want(count))

    def test_register_counts(self):
        for count in (0, 1, 4, 31, 32, 63, (1 << 64) - 1):
            self.both(bytes.fromhex('660fe2ca'), {1: A, 2: count}, count)

    def test_count_is_low64_only(self):
        # High qword of the source must not affect the count.
        self.both(bytes.fromhex('660fe2ca'), {1: A, 2: (0xFFFF << 64) | 4}, 4)

    def test_rex_r_b(self):
        # 66 45 0f e2 ca: psrad xmm9, xmm10
        self.both(bytes.fromhex('66450fe2ca'), {9: A, 10: 4}, 4, want_reg=9)

    def test_memory_unaligned(self):
        # 66 0f e2 08: psrad xmm1, [rax]
        mem = [(SRC, struct.pack('<Q', 4) + bytes(8))]
        emu = run_tag(bytes.fromhex('660fe208'), {1: A}, {0: SRC}, mem)
        self.assertEqual(emu.xmm[1], want(4))
        payload = bytearray(0x200)
        payload[3:11] = struct.pack('<Q', 4)
        m = run_err(bytes.fromhex('660fe208'), {1: A}, {0: err.PB + 3}, payload=bytes(payload))
        self.assertEqual(m.xmms[1], want(4))

    def test_rip_relative(self):
        code = bytes.fromhex('660fe20d00000000')  # psrad xmm1, [rip+0]
        mem = [(CODE + len(code), struct.pack('<Q', 31) + bytes(8))]
        self.assertEqual(run_tag(code, {1: A}, mem=mem).xmm[1], want(31))
        # run_err appends a ret byte after the code, shifting the target.
        code = bytes.fromhex('660fe20d01000000')
        mem = [(CODE + len(code) + 1, struct.pack('<Q', 31) + bytes(8))]
        self.assertEqual(run_err(code, {1: A}, mem=mem).xmms[1], want(31))

    def test_sib(self):
        # 66 0f e2 0c 48: psrad xmm1, [rax+rcx*2]
        mem = [(SRC, struct.pack('<Q', 32) + bytes(8))]
        emu = run_tag(bytes.fromhex('660fe20c48'), {1: A}, {0: SRC - 4, 1: 2}, mem)
        self.assertEqual(emu.xmm[1], want(32))
        payload = bytearray(0x200)
        payload[3:11] = struct.pack('<Q', 32)
        m = run_err(bytes.fromhex('660fe20c48'), {1: A},
                    {0: err.PB - 1, 1: 2}, payload=bytes(payload))
        self.assertEqual(m.xmms[1], want(32))

    def test_mmx_and_f2_f3_rejected(self):
        for code in ('0fe2ca', 'f20fe2ca', 'f30fe2ca'):
            with self.assertRaises(tag.Fault):
                run_tag(bytes.fromhex(code), {1: A, 2: 4})
            with self.assertRaises(err.Reject):
                run_err(bytes.fromhex(code), {1: A, 2: 4})


if __name__ == '__main__':
    unittest.main()

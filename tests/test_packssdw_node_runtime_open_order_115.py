#!/usr/bin/env python3
"""PACKSSDW (66 0F 6B) in the node #115 CLI-validator interpreter
(tools/node_runtime_cli_validators_115.py, callbacks 0x56544b0 /
0x56547d0 / 0x56546c0 / 0x5654920 / 0x5654a90, IPv4 reader
0x167ccb0) and the open-order threshold decoder/interpreter
(tools/open_order_threshold_115.py, gates 0x5495210 / 0x5495680).

Both modelled sibling packed forms but neither decoded PACKSSDW:
on main, 66 0f 6b ca raised Unsupported('opcode 0f 0x6b') in the
first and EvidenceError('unlisted opcode 0f 6b') in the second.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import node_runtime_cli_validators_115 as validators  # noqa: E402
import open_order_threshold_115 as threshold  # noqa: E402

# Signed dwords: destination lanes saturate low, source lanes high.
DST = [0, 32767, 32768, -32768]
SRC = [-32769, -1, 0x7fffffff, -0x80000000]
WANT_WORDS = [0, 32767, 32767, -32768, -32768, -1, 32767, -32768]


def pack(dwords):
    return sum((v & 0xffffffff) << (32 * k) for k, v in enumerate(dwords))


def want():
    return sum((v & 0xffff) << (16 * k) for k, v in enumerate(WANT_WORDS))


class _Img:
    def read(self, va, n):
        return bytes(n)


def run_validators(code, xmm=None, regs=None, mem=None):
    emu = validators.Emu(_Img())
    emu.ip = 0x1000
    emu.patches = {0x1000 + i: b for i, b in enumerate(code)}
    for idx, val in (xmm or {}).items():
        emu.xmm[idx] = val
    for idx, val in (regs or {}).items():
        emu.regs[idx] = val
    for addr, val in (mem or {}).items():
        emu.wr(addr, 16, val)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = 1
    emu.step()
    return emu


def run_threshold(code, xmm=None, regs=None, mem=None):
    insn = threshold.decode_one(code, 0, 0x1000)
    mach = threshold.Machine(None, [insn])
    for idx, val in (xmm or {}).items():
        mach.setx(('x', idx), val)
    for idx, val in (regs or {}).items():
        mach.regs[idx] = val
    if mem:
        arena = mach.arena(0x1000, strict=False)
        for addr, val in mem.items():
            mach.store(addr, 16, val)
        assert arena.base <= min(mem)
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = True
    mach.do_sse(insn)
    return mach


class PackssdwTest(unittest.TestCase):
    def test_register_form_saturates(self):
        # packssdw xmm1, xmm2
        code = bytes.fromhex('660f6bca')
        emu = run_validators(code, {1: pack(DST), 2: pack(SRC)})
        self.assertEqual(emu.xmm[1], want())
        self.assertEqual(emu.ip, 0x1000 + len(code))
        self.assertEqual((emu.cf, emu.zf, emu.sf, emu.of, emu.pf), (1, 1, 1, 1, 1))
        mach = run_threshold(code, {1: pack(DST), 2: pack(SRC)})
        self.assertEqual(mach.x128(('x', 1)), want())
        self.assertTrue(mach.cf and mach.zf and mach.sf and mach.of and mach.pf)

    def test_unaligned_memory_source(self):
        # packssdw xmm1, [rax+1]
        code = bytes.fromhex('660f6b4801')
        emu = run_validators(code, {1: pack(DST)}, regs={0: 0x2000},
                             mem={0x2001: pack(SRC)})
        self.assertEqual(emu.xmm[1], want())
        mach = run_threshold(code, {1: pack(DST)}, regs={0: 0x700000000001 - 1},
                             mem={0x700000000001: pack(SRC)})
        self.assertEqual(mach.x128(('x', 1)), want())

    def test_rex_extended_registers(self):
        # packssdw xmm9, xmm10  (66 45 0f 6b ca)
        code = bytes.fromhex('66450f6bca')
        emu = run_validators(code, {9: pack(DST), 10: pack(SRC)})
        self.assertEqual(emu.xmm[9], want())
        mach = run_threshold(code, {9: pack(DST), 10: pack(SRC)})
        self.assertEqual(mach.x128(('x', 9)), want())

    def test_non_sse_forms_refused(self):
        for code in (bytes.fromhex('0f6bca'),      # MMX form
                     bytes.fromhex('f2660f6bca'),  # F2 prefix
                     bytes.fromhex('f3660f6bca'),  # F3 prefix
                     bytes.fromhex('66f20f6bca'),
                     bytes.fromhex('66f30f6bca')):
            with self.assertRaises(validators.Unsupported, msg=code.hex()):
                run_validators(code, {1: pack(DST), 2: pack(SRC)})
            with self.assertRaises(threshold.EvidenceError, msg=code.hex()):
                threshold.decode_one(code, 0, 0x1000)


if __name__ == '__main__':
    unittest.main()

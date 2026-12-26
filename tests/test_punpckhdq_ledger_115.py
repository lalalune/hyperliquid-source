#!/usr/bin/env python3
"""PUNPCKHDQ 66 0F 6A in the ledger-maps / ledger-push interpreters (#115)."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULES = []
for name in ('ledger_maps_115', 'ledger_push_115'):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    MODULES.append(mod)

# dwords low->high: dest d0..d3, source s0..s3; result is d2, s2, d3, s3.
DEST = [0x11111111_22222222, 0x33333333_44444444]
SRC = [0x55555555_66666666, 0x77777777_88888888]
WANT = [0x88888888_44444444, 0x77777777_33333333]


def run(mod, code, dest=1, src=2):
    ins = mod.decode_one(bytes.fromhex(code), 0, 0x1000)
    m = mod.Machine(None, [ins])
    m.xmm[src] = list(SRC)
    m.xmm[dest] = list(DEST)
    m.cf = m.zf = True
    m.do_sse(ins)
    return m


class PunpckhdqLedgerTest(unittest.TestCase):
    def test_register_and_flags(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, '660f6aca')  # punpckhdq xmm1, xmm2
                self.assertEqual(m.xmm[1], WANT)
                self.assertEqual(m.xmm[2], SRC)
                self.assertTrue(m.cf and m.zf)
                self.assertFalse(m.sf or m.of or m.pf)

    def test_self(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, '660f6ac9', src=1)  # punpckhdq xmm1, xmm1
                self.assertEqual(m.xmm[1], [0x44444444_44444444, 0x33333333_33333333])

    def test_rex_r(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # 66 44 0f 6a ca: punpckhdq xmm9, xmm2
                m = run(mod, '66440f6aca', dest=9)
                self.assertEqual(m.xmm[9], WANT)

    def test_aligned_m128_and_unaligned_refused(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                ins = mod.decode_one(bytes.fromhex('660f6a08'), 0, 0x1000)  # xmm1, [rax]
                m = mod.Machine(None, [ins])
                arena = m.arena(0x1000, strict=False)
                m.regs[0] = arena.base
                m.store(arena.base, 8, SRC[0])
                m.store(arena.base + 8, 8, SRC[1])
                m.xmm[1] = list(DEST)
                m.do_sse(ins)
                self.assertEqual(m.xmm[1], WANT)
                m.regs[0] = arena.base + 4
                m.xmm[1] = list(DEST)
                with self.assertRaises(mod.Unmodelled):
                    m.do_sse(ins)

    def test_non_66_refused(self):
        for mod in MODULES:
            for code in ('0f6aca', 'f20f6aca', 'f30f6aca'):
                with self.subTest(mod=mod.__name__, code=code):
                    with self.assertRaises(mod.EvidenceError):
                        mod.decode_one(bytes.fromhex(code), 0, 0x1000)


if __name__ == '__main__':
    unittest.main()

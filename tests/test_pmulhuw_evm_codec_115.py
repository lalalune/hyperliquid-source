#!/usr/bin/env python3
"""PMULHUW (66 0F E4) in the EVM call-outcome / tx-type-name codec tools.

Both tools run concrete node #115 bodies (call-outcome visitors
0x2692850/0x2692a20 and serializer 0x5af5570; tx-type visitors
0x22dc0f0..0x5ae3fc0 and envelope serializers 0x2336410/0x44f1bd0)
through their own decode() + Machine.run() x86 interpreters, which
model the neighbouring SSE2 ops PCMPEQB (66 0F 74) and PAND (66 0F DB)
but rejected PMULHUW, the unsigned 16-bit-lane multiply-high.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import evm_call_outcome_codec_115 as outcome  # noqa: E402
import evm_tx_type_name_codec_115 as txtype  # noqa: E402

MODULES = (outcome, txtype)


def fake_image(mod, code):
    # Subclass each module's own Image without parsing an ELF: only
    # decode's read/cache surface is used.
    class Image(mod.Image):
        def __init__(self):
            self.code = code
            self.cache = {}

        def read(self, va, n):
            chunk = self.code[va:va + n]
            return chunk + b'\x90' * (n - len(chunk))

    return Image()


def run(mod, code, xmm=None, regs=None, mem=None):
    machine = mod.Machine(fake_image(mod, code), {})
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, value in (mem or {}).items():
        machine.store(addr, value, 16)
    machine.zf = machine.cf = True
    machine.run(0)
    return machine


def lanes(values):
    return sum(v << (16 * k) for k, v in enumerate(values))


class PmulhuwTest(unittest.TestCase):
    def test_register_high_halves(self):
        # pmulhuw xmm1, xmm2 ; ret
        a = [0xffff, 0x8000, 0x0100, 0x0001, 0x1234, 0, 0xff00, 0x00ff]
        b = [0xffff, 0x8000, 0x0100, 0xffff, 0x1000, 0xffff, 0x00ff, 0xff00]
        want = [((x * y) >> 16) & 0xffff for x, y in zip(a, b)]
        # spot-check the arithmetic independently of the loop above
        self.assertEqual(want[:4], [0xfffe, 0x4000, 0x0001, 0x0000])
        for mod in MODULES:
            m = run(mod, bytes.fromhex('660fe4cac3'),
                    xmm={1: lanes(a), 2: lanes(b)})
            self.assertEqual(m.xmm[1], lanes(want), mod.__name__)
            self.assertTrue(m.zf and m.cf, mod.__name__)  # flags untouched

    def test_memory_source_aligned(self):
        # pmulhuw xmm2, [rax] ; ret  (66 0f e4 10)
        addr = 0x1000_0000
        for mod in MODULES:
            m = run(mod, bytes.fromhex('660fe410c3'),
                    xmm={2: lanes([0xffff] * 8)}, regs={0: addr},
                    mem={addr: lanes([0x8000] * 8)})
            self.assertEqual(m.xmm[2], lanes([0x7fff] * 8), mod.__name__)

    def test_memory_source_unaligned_rejected(self):
        # pmulhuw xmm2, [rax+3] ; ret  (66 0f e4 50 03) -- #GP on hardware
        addr = 0x1000_0000
        for mod in MODULES:
            with self.assertRaises(mod.Reject, msg=mod.__name__):
                run(mod, bytes.fromhex('660fe45003c3'),
                    xmm={2: lanes([0xffff] * 8)}, regs={0: addr},
                    mem={addr + 3: lanes([0x8000] * 8)})

    def test_rex_extended_registers(self):
        # pmulhuw xmm9, xmm11 ; ret  (66 45 0f e4 cb)
        for mod in MODULES:
            m = run(mod, bytes.fromhex('66450fe4cbc3'),
                    xmm={9: lanes([0xffff] * 8), 11: lanes([0xffff] * 8)})
            self.assertEqual(m.xmm[9], lanes([0xfffe] * 8), mod.__name__)

    def test_mmx_and_rep_forms_refused(self):
        for mod in MODULES:
            for code in ('0fe4cac3', 'f30fe4cac3', 'f2660fe4cac3'):
                with self.assertRaises(mod.Reject, msg=(mod.__name__, code)):
                    run(mod, bytes.fromhex(code))


if __name__ == '__main__':
    unittest.main()

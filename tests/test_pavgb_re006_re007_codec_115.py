#!/usr/bin/env python3
"""PAVGB (66 0F E0) in the re006 Tif and re007 margin-mode codec interpreters.

Both tools model the neighbouring SSE2 byte ops PCMPEQB (66 0F 74) and
PAND (66 0F DB) but rejected the unsigned byte average PAVGB, a real
instruction in the node #115 bodies they interpret.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import re006_tif_codec_115 as tif  # noqa: E402
import re007_margin_mode_codec_115 as margin  # noqa: E402

MODULES = (tif, margin)


def fake_image(mod, code):
    # Subclass each module's own Image (one Machine isinstance-checks it)
    # without parsing an ELF: only decode's read/cache surface is used.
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
    return sum(v << (8 * k) for k, v in enumerate(values))


class PavgbTest(unittest.TestCase):
    def test_register_average_rounds_up(self):
        # pavgb xmm1, xmm0 ; ret
        a = [0, 1, 10, 255, 100, 7] + [0] * 10
        b = [1, 2, 20, 255, 101, 8] + [255] * 10
        want = [1, 2, 15, 255, 101, 8] + [128] * 10
        for mod in MODULES:
            m = run(mod, bytes.fromhex('660fe0c8c3'),
                    xmm={1: lanes(a), 0: lanes(b)})
            self.assertEqual(m.xmm[1], lanes(want), mod.__name__)
            self.assertTrue(m.zf and m.cf, mod.__name__)  # flags untouched

    def test_memory_source(self):
        # pavgb xmm2, [rax] ; ret
        addr = 0x1000_0000
        for mod in MODULES:
            m = run(mod, bytes.fromhex('660fe010c3'),
                    xmm={2: lanes([200] * 16)}, regs={0: addr},
                    mem={addr: lanes([100] * 16)})
            self.assertEqual(m.xmm[2], lanes([150] * 16), mod.__name__)

    def test_rex_extended_registers(self):
        # pavgb xmm9, xmm11 ; ret  (66 45 0f e0 cb)
        for mod in MODULES:
            m = run(mod, bytes.fromhex('66450fe0cbc3'),
                    xmm={9: lanes([0] * 16), 11: lanes([3] * 16)})
            self.assertEqual(m.xmm[9], lanes([2] * 16), mod.__name__)

    def test_mmx_and_rep_forms_refused(self):
        for mod in MODULES:
            for code in ('0fe0c8c3', 'f30fe0c8c3'):
                with self.assertRaises(mod.Reject, msg=(mod.__name__, code)):
                    run(mod, bytes.fromhex(code))


if __name__ == '__main__':
    unittest.main()

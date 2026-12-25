#!/usr/bin/env python3
"""inc/dec must set OF on signed overflow (INT_MAX+1 / INT_MIN-1), CF preserved."""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import hip3_disabled_state_codec_115 as hip3
import action_wire_vote_weight_writer_115 as vote

class FakeImage:
    cache = {}
    def read(self, va, n): raise AssertionError('no image reads expected')

def run_one(mod, op, size, value, cf):
    seq = {0x1000: mod.Insn(va=0x1000, length=1, op=op, size=size, rm=('reg', 0)),
           0x1001: mod.Insn(va=0x1001, length=1, op='ret', size=8, rm=('reg', 0))}
    orig = mod.decode
    mod.decode = lambda image, va: seq[va]
    try:
        m = mod.Machine(FakeImage(), {})
        m.regs[0] = value
        m.cf = cf
        m.of = None  # sentinel: must be assigned by inc/dec
        m.run(0x1000)
        return m
    finally:
        mod.decode = orig

class IncDecOF(unittest.TestCase):
    def check(self, mod):
        for size in (1, 2, 4, 8):
            top = 1 << (8 * size - 1); mask = (1 << (8 * size)) - 1
            cases = [('inc', top - 1, True, top), ('inc', top - 2, False, top - 1),
                     ('inc', mask, False, 0), ('inc', 0, False, 1),
                     ('dec', top, True, top - 1), ('dec', top + 1, False, top),
                     ('dec', 0, False, mask), ('dec', 1, False, 0)]
            for op, val, want_of, want_r in cases:
                for cf in (False, True):
                    with self.subTest(mod=mod.__name__, op=op, size=size, val=hex(val), cf=cf):
                        m = run_one(mod, op, size, val, cf)
                        self.assertIs(m.of, want_of)
                        self.assertIs(m.cf, cf)  # inc/dec preserve CF
                        self.assertEqual(m.regs[0] & mask, want_r)
                        self.assertEqual(m.zf, want_r == 0)
                        self.assertEqual(m.sf, bool(want_r >> (8 * size - 1)))
    def test_hip3_disabled_state_codec(self): self.check(hip3)
    def test_action_wire_vote_weight_writer(self): self.check(vote)

if __name__ == '__main__':
    unittest.main()

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import ledger_maps_115 as maps  # noqa: E402
import ledger_push_115 as push  # noqa: E402

TOOLS = (maps, push)
A = [0x0123456789abcdef, 0xfedcba9876543210]
B = [0x0f0f0f0f0f0f0f0f, 0xf0f0f0f0f0f0f0f0]
X = [a ^ b for a, b in zip(A, B)]


def run(t, code, setup):
    insns = [t.decode_one(code + b'\x90' * 16, 0, 0x1000),
             t.decode_one(b'\xc3' + b'\x90' * 16, 0, 0x1000 + len(code))]
    m = t.Machine(None, insns)
    setup(m)
    m.run(0x1000)
    return m


class TestXorpsXorpdDistinct(unittest.TestCase):
    def test_xorps_distinct_registers(self):
        for t in TOOLS:
            m = run(t, b'\x0f\x57\xca', lambda m: m.xmm.__setitem__(slice(1, 3), [list(A), list(B)]))
            self.assertEqual(m.xmm[1], X)
            self.assertEqual(m.xmm[2], B)

    def test_xorpd_distinct_registers(self):
        for t in TOOLS:
            def setup(m):
                m.xmm[3], m.xmm[4] = list(A), list(B)
            m = run(t, b'\x66\x0f\x57\xdc', setup)
            self.assertEqual(m.xmm[3], X)

    def test_xorps_memory_source_and_same_register_zeroing(self):
        for t in TOOLS:
            def setup(m):
                arena = m.arena(64, strict=False)
                m.regs[0] = arena.base
                m.store(arena.base, 8, B[0])
                m.store(arena.base + 8, 8, B[1])
                m.xmm[1] = list(A)
            m = run(t, b'\x0f\x57\x08', setup)
            self.assertEqual(m.xmm[1], X)
            m = run(t, b'\x0f\x57\xc9', lambda m: m.xmm.__setitem__(1, list(A)))
            self.assertEqual(m.xmm[1], [0, 0])


if __name__ == '__main__':
    unittest.main()

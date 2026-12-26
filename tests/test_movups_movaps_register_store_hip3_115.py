import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import hip3_limits_schema_codec_115 as limits  # noqa: E402
import hip3_subrecord_helpers_115 as subrecord  # noqa: E402

TOOLS = (limits, subrecord)
VALUE = 0x0123456789abcdeffedcba9876543210


class Image:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return (self.code + b'\x90' * 32)[va - 0x1000:va - 0x1000 + n]


def run(t, code, setup=lambda m: None):
    m = t.Machine(Image(code), {})
    setup(m)
    m.run(0x1000)
    return m


class TestMovupsMovapsRegisterStore(unittest.TestCase):
    def test_movups_register_store_copies_xmm(self):
        # 0f 11 ca: movups xmm2, xmm1 (mod=3 register form).
        for t in TOOLS:
            m = run(t, b'\x0f\x11\xca\xc3',
                    lambda m: m.xmm.__setitem__(1, VALUE))
            self.assertEqual(m.xmm[2], VALUE)
            self.assertEqual(m.xmm[1], VALUE)

    def test_movaps_register_store_copies_xmm(self):
        # 0f 29 ca: movaps xmm2, xmm1; no alignment fault applies
        # to a register destination.
        for t in TOOLS:
            m = run(t, b'\x0f\x29\xca\xc3',
                    lambda m: m.xmm.__setitem__(1, VALUE))
            self.assertEqual(m.xmm[2], VALUE)

    def test_memory_store_and_load_register_controls(self):
        for t in TOOLS:
            def setup(m):
                m.regs[0] = 0x2000_0001  # unaligned scratch address
                m.xmm[1] = VALUE
            # 0f 11 08: movups [rax], xmm1 still stores unaligned.
            m = run(t, b'\x0f\x11\x08\xc3', setup)
            self.assertEqual(m.load(0x2000_0001, 16), VALUE)
            # 0f 29 08: movaps [rax], xmm1 still faults unaligned.
            with self.assertRaises(t.Reject):
                run(t, b'\x0f\x29\x08\xc3', setup)
            # 0f 10 ca: movups xmm1, xmm2 load form unchanged.
            m = run(t, b'\x0f\x10\xca\xc3',
                    lambda m: m.xmm.__setitem__(2, VALUE))
            self.assertEqual(m.xmm[1], VALUE)


if __name__ == '__main__':
    unittest.main()

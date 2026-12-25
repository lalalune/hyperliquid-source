import unittest

from tools import ledger_maps_115 as maps
from tools import ledger_push_115 as push

MODULES = (maps, push)


def run(mod, code, regs=None, xmm0=None):
    ins = mod.decode_one(bytes(code), 0, 0x1000)
    m = mod.Machine(None, [ins])
    for idx, val in (regs or {}).items():
        m.regs[idx] = val
    if xmm0 is not None:
        m.xmm[0] = [mod.f2b(xmm0), 0]
    m.do_sse(ins)
    return m


class Cvtsi2sdWidthTest(unittest.TestCase):
    def test_cvtsi2sd_32bit_source_sign_extends(self):
        # F2 0F 2A C0: cvtsi2sd xmm0, eax with eax = -1 (upper rax junk)
        for mod in MODULES:
            m = run(mod, [0xF2, 0x0F, 0x2A, 0xC0], regs={0: 0x12345678_FFFFFFFF})
            self.assertEqual(m.xmm[0][0], mod.f2b(-1.0), mod.__name__)

    def test_cvtsi2sd_64bit_source_sign_extends(self):
        # F2 48 0F 2A C0: cvtsi2sd xmm0, rax with rax = -1
        for mod in MODULES:
            m = run(mod, [0xF2, 0x48, 0x0F, 0x2A, 0xC0], regs={0: (1 << 64) - 1})
            self.assertEqual(m.xmm[0][0], mod.f2b(-1.0), mod.__name__)

    def test_cvttsd2si_32bit_out_of_range_is_indefinite(self):
        # F2 0F 2C C0: cvttsd2si eax, xmm0; 3e9 does not fit in int32
        for mod in MODULES:
            m = run(mod, [0xF2, 0x0F, 0x2C, 0xC0], regs={0: (1 << 64) - 1}, xmm0=3e9)
            self.assertEqual(m.regs[0], 0x80000000, mod.__name__)

    def test_cvttsd2si_32bit_nan_is_indefinite(self):
        for mod in MODULES:
            m = run(mod, [0xF2, 0x0F, 0x2C, 0xC0], xmm0=float('nan'))
            self.assertEqual(m.regs[0], 0x80000000, mod.__name__)

    def test_cvttsd2si_64bit_still_uses_64bit_range(self):
        # F2 48 0F 2C C0: cvttsd2si rax, xmm0; 3e9 fits in int64
        for mod in MODULES:
            m = run(mod, [0xF2, 0x48, 0x0F, 0x2C, 0xC0], xmm0=3e9)
            self.assertEqual(m.regs[0], 3000000000, mod.__name__)

    def test_cvttsd2si_32bit_in_range_truncates(self):
        for mod in MODULES:
            m = run(mod, [0xF2, 0x0F, 0x2C, 0xC0], regs={0: (1 << 64) - 1}, xmm0=-2.5)
            self.assertEqual(m.regs[0], 0xFFFFFFFE, mod.__name__)


if __name__ == '__main__':
    unittest.main()

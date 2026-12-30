import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_storage_account_extcodecopy115 as target  # noqa: E402

class FakeImage:
    relative = {}
    def __init__(self, code):
        self._code = code
    def code(self, va, n):
        return (self._code + b"\x90" * n)[:n]
    def section_of(self, at):
        return (None, None)
    def read(self, at, size):
        return bytes(size)

def run(code, regs, cf=False):
    m = target.Machine(FakeImage(code))
    for i, v in regs.items():
        m.regs[i] = v
    m.cf = cf
    return m, m.step(0x1000)

class ThemeTests(unittest.TestCase):
    def test_pmulhuw_high_half_unsigned(self):
        m = target.Machine(FakeImage(b"\x66\x0f\xe4\xc1"))
        m.xmm[0] = 0xFFFF
        m.xmm[1] = 0xFFFF
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFF, 0xFFFE)
    def test_pmuludq_even_dwords(self):
        m = target.Machine(FakeImage(b"\x66\x0f\xf4\xc1"))
        m.xmm[0] = 3 | (5 << 64)
        m.xmm[1] = 7 | (11 << 64)
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 21 | (55 << 64))

if __name__ == "__main__":
    unittest.main()

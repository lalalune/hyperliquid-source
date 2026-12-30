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
    def test_punpcklwd_interleaves_low_words(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x61\xc1"))
        m.xmm[0] = 1 | (2 << 16) | (3 << 32) | (4 << 48)
        m.xmm[1] = 5 | (6 << 16) | (7 << 32) | (8 << 48)
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 1 | (5 << 16) | (2 << 32) | (6 << 48) | (3 << 64) | (7 << 80) | (4 << 96) | (8 << 112))
    def test_punpckldq_interleaves_low_dwords(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x62\xc1"))
        m.xmm[0] = 1 | (2 << 32)
        m.xmm[1] = 3 | (4 << 32)
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 1 | (3 << 32) | (2 << 64) | (4 << 96))

if __name__ == "__main__":
    unittest.main()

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
    def test_paddsb_saturates(self):
        m = target.Machine(FakeImage(b"\x66\x0f\xec\xc1"))
        m.xmm[0] = 100 | (0x9C << 8)
        m.xmm[1] = 100 | (0x9C << 8)
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFF, 127 | (0x80 << 8))
    def test_paddsw_saturates(self):
        m = target.Machine(FakeImage(b"\x66\x0f\xed\xc1"))
        m.xmm[0] = 30000
        m.xmm[1] = 10000
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFF, 32767)

if __name__ == "__main__":
    unittest.main()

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
    def test_paddusb_saturates(self):
        m = target.Machine(FakeImage(b"\x66\x0f\xdc\xc1"))
        m.xmm[0] = 200 | (10 << 8)
        m.xmm[1] = 100 | (20 << 8)
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFF, 255 | (30 << 8))
    def test_paddusw_saturates(self):
        m = target.Machine(FakeImage(b"\x66\x0f\xdd\xc1"))
        m.xmm[0] = 60000
        m.xmm[1] = 10000
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFF, 65535)

if __name__ == "__main__":
    unittest.main()

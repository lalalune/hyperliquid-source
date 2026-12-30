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
    def test_packsswb_saturates_signed(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x63\xc1"))
        m.xmm[0] = 200 | (0xFF38 << 16) | (100 << 32)
        m.xmm[1] = 0xFF9C
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFFFF, 127 | (0x80 << 8) | (100 << 16))
        self.assertEqual((m.xmm[0] >> 64) & 0xFF, 0x9C)
    def test_packuswb_saturates_unsigned(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x67\xc1"))
        m.xmm[0] = 300 | (0xFFFF << 16) | (100 << 32)
        m.xmm[1] = 0
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFFFF, 255 | (0 << 8) | (100 << 16))

if __name__ == "__main__":
    unittest.main()

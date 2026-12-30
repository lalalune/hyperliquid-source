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
    def test_packssdw_saturates(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x6b\xc1"))
        m.xmm[0] = 70000 | (0xFFFF0000 << 32)
        m.xmm[1] = 100
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 32767 | (0x8000 << 16))
        self.assertEqual((m.xmm[0] >> 64) & 0xFFFF, 100)

if __name__ == "__main__":
    unittest.main()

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

class ThemeTests(unittest.TestCase):
    def test_maskmovdqu_masked_bytes(self):
        m = target.Machine(FakeImage(b"\x66\x0f\xf7\xc1"))
        m.regs[7] = m.regs[4]
        m.store(m.regs[4], 16, 0)
        m.xmm[0] = 0x03020100
        m.xmm[1] = 0x80008000
        m.step(0x1000)
        self.assertEqual(m.load(m.regs[4], 4), 0x03000100)

if __name__ == "__main__":
    unittest.main()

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
    def test_pcmpestr_0f3a_equal_each(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x3a\\x61\xc1\x08"))
        m.xmm[0] = int.from_bytes(b'abc', 'little')
        m.xmm[1] = int.from_bytes(b'axc', 'little')
        m.regs[0] = 3
        m.regs[2] = 3
        m.step(0x1000)
        self.assertEqual(m.regs[1] & 0xFFFFFFFF, 0)
        self.assertTrue(m.cf)

if __name__ == "__main__":
    unittest.main()

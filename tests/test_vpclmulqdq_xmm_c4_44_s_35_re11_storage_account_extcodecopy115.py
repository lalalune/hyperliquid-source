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
    def test_vpclmulqdq_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x69\x44\xc1\x11"))
        m.xmm[2] = 0x123456789abcdef1111222233334444
        m.xmm[1] = 0xfedcba98765432105555666677778888
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xe038d8688850b040a0789828c810f0)

if __name__ == "__main__":
    unittest.main()

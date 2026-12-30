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
    def test_aesenclast_zero_state(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x38\xdd\xc1"))
        m.xmm[0] = 0
        m.xmm[1] = 0
        m.step(0x1000)
        self.assertEqual(m.xmm[0], int.from_bytes(b'c' * 16, 'little'))
    def test_aesdeclast_zero_state(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x38\xdf\xc1"))
        m.xmm[0] = 0
        m.xmm[1] = 0
        m.step(0x1000)
        self.assertEqual(m.xmm[0], int.from_bytes(b'R' * 16, 'little'))
    def test_aesenc_zero_state(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x38\xdc\xc1"))
        m.xmm[0] = 0
        m.xmm[1] = 0
        m.step(0x1000)
        self.assertEqual(m.xmm[0], int.from_bytes(b'c' * 16, 'little'))

if __name__ == "__main__":
    unittest.main()

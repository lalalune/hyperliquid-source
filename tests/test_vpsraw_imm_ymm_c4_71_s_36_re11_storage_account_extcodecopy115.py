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
    def test_vpsraw_imm_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x7d\x71\xe1\x04"))
        m.ymm = [0] * 16
        m.ymm[1] = 0x7fff0123480010007fff0123480010007fff0123480010007fff012348001
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xffff0123f8000000ffff0123f8000000ffff0123f8000000ffff0123f800)

if __name__ == "__main__":
    unittest.main()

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
    def test_vhsubpd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x6d\x7d\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0xbff0000000000000400800000000000040040000000000003ff8000000000000
        m.ymm[1] = 0x4014000000000000c01400000000000040340000000000004024000000000000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xc0240000000000004010000000000000c024000000000000bff0000000000000)

if __name__ == "__main__":
    unittest.main()

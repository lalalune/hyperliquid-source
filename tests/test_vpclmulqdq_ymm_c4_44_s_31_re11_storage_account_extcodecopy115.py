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
    def test_vpclmulqdq_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x6d\x44\xc1\x10"))
        m.ymm = [0] * 16
        m.ymm[2] = 0xb000000000000000700000000000000050000000000000003
        m.ymm[1] = 0x1700000000000000130000000000000011000000000000000d
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xad00000000000000000000000000000039)

if __name__ == "__main__":
    unittest.main()

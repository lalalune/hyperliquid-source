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
    def test_vpsllvd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x47\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x7fffffff00000003ffffffff4000000000000007fffffff01234567880000001
        m.ymm[1] = 0x800000020000000020000001f00000000000000210000000400000001
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xffffff0000000000fffffffc0000000000000007000000002345678000000002)

if __name__ == "__main__":
    unittest.main()

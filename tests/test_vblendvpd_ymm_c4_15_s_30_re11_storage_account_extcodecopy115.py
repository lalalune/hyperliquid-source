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
    def test_vblendvpd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x15\xc1\x30"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x4000000000000000300000000000000020000000000000001
        m.ymm[1] = 0x68000000000000006700000000000000660000000000000065
        m.ymm[3] = 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x68000000000000000300000000000000660000000000000001)

if __name__ == "__main__":
    unittest.main()

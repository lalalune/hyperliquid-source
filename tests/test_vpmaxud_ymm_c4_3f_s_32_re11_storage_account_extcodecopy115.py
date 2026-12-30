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
    def test_vpmaxud_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x3f\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x90000ea600000000300000001ffffffff000000000000000700000005
        m.ymm[1] = 0xea600000000900000003ffffffff00000001000000000000000500000007
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xea600000ea6000000003ffffffffffffffff000000000000000700000007)

if __name__ == "__main__":
    unittest.main()

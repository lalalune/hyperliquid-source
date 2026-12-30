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
    def test_vpsignw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x09\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x2fd800280feb6014a0000fff7000901a4ffff0001fc1803e80000fff90005
        m.ymm[1] = 0xffff0001ffff0001ffffffff00010000fffe0002fffd000000050001ffff
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x2800280014a014a00000009000900000001000103e800000000fff9fffb)

if __name__ == "__main__":
    unittest.main()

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
    def test_vphaddsw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x03\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x8000700060005fff700098ad08ad000040003000200010007fffb75307530
        m.ymm[1] = 0x10002000300048ad08ad00001ffff000500060007000875307530fff6000a
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x3000780000000000f000b00008000000b000f7fff00000007000300027fff)

if __name__ == "__main__":
    unittest.main()

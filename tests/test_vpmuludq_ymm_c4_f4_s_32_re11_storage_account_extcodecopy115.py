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
    def test_vpmuludq_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x6d\xf4\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x20001869f0000000100003039000000090000000300000007ee6b2800
        m.ymm[1] = 0x500015b38000000030000d43100000006000000040000000800000003
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x211cef7c80000000027f86ee9000000000000000c00000002cb417800)

if __name__ == "__main__":
    unittest.main()

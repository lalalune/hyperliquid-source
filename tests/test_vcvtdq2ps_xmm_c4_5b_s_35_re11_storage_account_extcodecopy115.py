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
    def test_vcvtdq2ps_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x00\x5b\xc1"))
        m.xmm[1] = 0xffffffff00000064fffffff900000003
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xbf80000042c80000c0e0000040400000)

if __name__ == "__main__":
    unittest.main()

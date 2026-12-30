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
    def test_vpunpckhbw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\xed\x68\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201
        m.ymm[1] = 0x84838281807f7e7d7c7b7a797877767574737271706f6e6d6c6b6a6968676665
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x8420831f821e811d801c7f1b7e1a7d197410730f720e710d700c6f0b6e0a6d09)

if __name__ == "__main__":
    unittest.main()

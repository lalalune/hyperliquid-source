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
    def test_vrsqrtps_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x04\x52\xc1"))
        m.ymm = [0] * 16
        m.ymm[1] = 0x424400004210000041c800003f8000003e800000418000004110000040800000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x3e1249253e2aaaab3e4ccccd3f800000400000003e8000003eaaaaab3f000000)

if __name__ == "__main__":
    unittest.main()

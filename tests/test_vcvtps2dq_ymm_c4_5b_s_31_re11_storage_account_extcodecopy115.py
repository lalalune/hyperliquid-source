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
    def test_vcvtps2dq_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x05\x5b\xc1"))
        m.ymm = [0] * 16
        m.ymm[1] = 0xc108000040f00000c0d3333340accccd40900000c0600000402666663fb33333
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xfffffff800000008fffffff90000000500000004fffffffc0000000300000001)

if __name__ == "__main__":
    unittest.main()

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
    def test_vroundps_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x05\x08\xc1\x0d"))
        m.ymm = [0] * 16
        m.ymm[1] = 0x4108000040f00000c0d0000040b0000040900000c0600000402000003fc00000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x4100000040e00000c0e0000040a0000040800000c0800000400000003f800000)

if __name__ == "__main__":
    unittest.main()

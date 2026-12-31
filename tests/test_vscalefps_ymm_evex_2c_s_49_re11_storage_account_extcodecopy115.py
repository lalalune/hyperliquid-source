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
    def test_vscalefps_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x6d\x28\x2c\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x42280000c040000040400000c2c8000042c8000000000000c01000003fc00000
        m.ymm[1] = 0x3f000000c000000040000000c04000000000000040a00000bff333333ff33333
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x42280000bf40000041400000c148000042c8000000000000bf10000040400000)

if __name__ == "__main__":
    unittest.main()

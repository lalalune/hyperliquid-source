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
    def test_vpcmpeqb_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf1\x6d\x28\x74\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x2c040df2100f7092aff019c6400f90502c040df2100f7092aff019c6400f905
        m.ymm[1] = 0x3c041e02101f8092b00019d6500fa0602c141df2201f70a2bff029d6401fa05
        m.step(0x1000)
        self.assertEqual(m.k[0], 0x49249249)

if __name__ == "__main__":
    unittest.main()

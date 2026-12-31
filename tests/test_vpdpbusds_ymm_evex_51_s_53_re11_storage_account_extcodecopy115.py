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
    def test_vpdpbusds_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x6d\x28\x51\xc1"))
        m.ymm = [0] * 16
        m.ymm[0] = 0xfffffffb000003e8800000007ffffffffffffffb000003e8800000007fffffff
        m.ymm[2] = 0x6464646400000000010101010a0002ff6464646400000000010101010a0002ff
        m.ymm[1] = 0xfe02fe020505050580808080807f03fffe02fe020505050580808080807f03ff
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xfffffffb000003e8800000007ffffa06fffffffb000003e8800000007ffffa06)

if __name__ == "__main__":
    unittest.main()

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
    def test_vpcmpeqw_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf1\x6d\x48\x75\xc1"))
        m.zmm = [0] * 16
        m.zmm[2] = 0xffd6002afed4012ccfc730390001ffff0007ff9c0064000080007fff000afffbffd6002afed4012ccfc730390001ffff0007ff9c0064000080007fff000afffb
        m.zmm[1] = 0xffd7002afed5012dcfc7303a0002ffff0008ff9d0064000180017fff000bfffcffd6002bfed5012ccfc8303a000100000008ff9c0065000180008000000bfffb
        m.step(0x1000)
        self.assertEqual(m.k[0], 0x49249249)

if __name__ == "__main__":
    unittest.main()

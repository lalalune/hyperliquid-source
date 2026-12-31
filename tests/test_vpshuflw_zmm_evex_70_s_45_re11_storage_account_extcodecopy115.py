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
    def test_vpshuflw_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf1\x7f\x48\x70\xc1\x1b"))
        m.zmm = [0] * 16
        m.zmm[2] = 0xffd6002afed4012ccfc730390001ffff0007ff9c0064000080007fff000afffbffd6002afed4012ccfc730390001ffff0007ff9c0064000080007fff000afffb
        m.zmm[1] = 0xffd5002afed5012dcfc63038ffff00010007ff9b00630000ffff0001ffec0003ffd5002afed5012dcfc63038ffff00010007ff9b00630000ffff0001ffec0003
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0xffd5002afed5012d0001ffff3038cfc60007ff9b006300000003ffec0001ffffffd5002afed5012d0001ffff3038cfc60007ff9b006300000003ffec0001ffff)

if __name__ == "__main__":
    unittest.main()

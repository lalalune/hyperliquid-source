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
    def test_vpsravw_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xed\x28\x11\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0xffd6002afed4012ccfc730390001ffff0007ff9c0064000080007fff000afffb
        m.ymm[1] = 0x8000700ff000000110010000f00010008000700ff000000110010000f0001
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xffff0000ffff012cffff00000000ffff0000ffff00000000ffff00000000fffd)

if __name__ == "__main__":
    unittest.main()

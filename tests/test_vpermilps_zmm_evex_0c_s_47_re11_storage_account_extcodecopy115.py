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
    def test_vpermilps_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x6d\x48\x0c\xc1"))
        m.zmm = [0] * 16
        m.zmm[2] = 0x1a4ffffffff00000001fffe7960000186a000000000fffeee9000000005000001a4ffffffff00000001fffe7960000186a000000000fffeee9000000005
        m.zmm[1] = 0x1000000000000000300000002000000000000000100000002000000030000000100000000000000030000000200000000000000010000000200000003
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x1fffe7960000001a4ffffffff00000005fffeee9000000000000186a000000001fffe7960000001a4ffffffff00000005fffeee9000000000000186a0)

if __name__ == "__main__":
    unittest.main()

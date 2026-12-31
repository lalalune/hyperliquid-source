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
    def test_vpternlogd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\x6d\x48\x25\xc1\x96"))
        m.zmm = [0] * 16
        m.zmm[0] = 0x1a4ffffffff00000001fffe7960000186a000000000fffeee9000000005000001a4ffffffff00000001fffe7960000186a000000000fffeee9000000005
        m.zmm[2] = 0xfffffffe00000002fffffffd000000000000000500000001ffffffff00000000fffffffe00000002fffffffd000000000000000500000001ffffffff
        m.zmm[1] = 0x1234567855555555333333330f0f0f0f1234567855555555333333330f0f0f0f1234567855555555333333330f0f0f0f1234567855555555333333330f0f0f0f
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x123457dc55555554333333300f0e89921235d0d855555550cccddda2f0f0f0f5123457dc55555554333333300f0e89921235d0d855555550cccddda2f0f0f0f5)

if __name__ == "__main__":
    unittest.main()

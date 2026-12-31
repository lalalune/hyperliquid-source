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
    def test_vpconflictd_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x7d\x48\xc4\xc1"))
        m.zmm = [0] * 16
        m.zmm[1] = 0x7000000050000000900000007000000050000000500000007000000050000000700000005000000090000000700000005000000050000000700000005
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x129200000d4d00000020000002920000054d0000014d000000920000004d000000120000000d000000000000000200000005000000010000000000000000)

if __name__ == "__main__":
    unittest.main()

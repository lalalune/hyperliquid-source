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
    def test_vpconflictq_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xfd\x48\xc4\xc1"))
        m.zmm = [0] * 16
        m.zmm[1] = 0x90000000000000009000000000000000300000000000000090000000000000009000000000000000900000000000000030000000000000009
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x5d000000000000001d0000000000000002000000000000000d0000000000000005000000000000000100000000000000000000000000000000)

if __name__ == "__main__":
    unittest.main()

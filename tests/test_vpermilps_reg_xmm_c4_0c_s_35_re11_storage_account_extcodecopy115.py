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
    def test_vpermilps_reg_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x69\x0c\xc1"))
        m.xmm[2] = 0xcb000000ca000000c9000000c8
        m.xmm[1] = 0x1000000030000000000000002
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xc9000000cb000000c8000000ca)

if __name__ == "__main__":
    unittest.main()

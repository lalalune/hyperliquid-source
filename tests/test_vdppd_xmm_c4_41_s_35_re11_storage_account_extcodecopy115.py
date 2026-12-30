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
    def test_vdppd_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x69\x41\xc1\x31"))
        m.xmm[2] = 0xc0000000000000003ff8000000000000
        m.xmm[1] = 0x3fe00000000000004010000000000000
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x4014000000000000)

if __name__ == "__main__":
    unittest.main()

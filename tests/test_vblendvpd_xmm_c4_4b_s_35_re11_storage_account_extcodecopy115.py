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
    def test_vblendvpd_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x69\x4b\xc1\x00"))
        m.xmm[0] = 0xffffffffffffffff0000000000000000
        m.xmm[2] = 0xb000000000000000a
        m.xmm[1] = 0x150000000000000014
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x15000000000000000a)

if __name__ == "__main__":
    unittest.main()

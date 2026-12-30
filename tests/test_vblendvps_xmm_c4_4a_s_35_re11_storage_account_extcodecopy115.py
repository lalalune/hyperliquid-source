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
    def test_vblendvps_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x69\x4a\xc1\x00"))
        m.xmm[0] = 0xffffffffffffffff00000000
        m.xmm[2] = 0xd0000000c0000000b0000000a
        m.xmm[1] = 0x17000000160000001500000014
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xd00000016000000150000000a)

if __name__ == "__main__":
    unittest.main()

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
    def test_vfnnmadd132ps_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x69\x9c\xc1"))
        m.xmm[0] = 0x408000003f000000bfc0000040000000
        m.xmm[2] = 0x3fc00000c08000004000000040400000
        m.xmm[1] = 0xc0000000400000003f00000040800000
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x41180000c0a0000040300000c0a00000)

if __name__ == "__main__":
    unittest.main()

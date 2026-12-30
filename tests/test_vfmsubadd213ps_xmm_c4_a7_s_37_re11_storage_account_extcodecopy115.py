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
    def test_vfmsubadd213ps_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x69\xa7\xc1"))
        m.xmm[0] = 0x40a00000408000004040000040000000
        m.xmm[2] = 0x40c0000040a000004080000040400000
        m.xmm[1] = 0x40e0000040c0000040a0000040800000
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x41b8000041d0000040e0000041200000)

if __name__ == "__main__":
    unittest.main()

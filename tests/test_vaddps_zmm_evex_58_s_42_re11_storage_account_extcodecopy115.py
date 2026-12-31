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
    def test_vaddps_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf1\x6c\x48\x58\xc1"))
        m.zmm = [0] * 16
        m.zmm[2] = 0x42280000c040000040400000c2c8000042c8000000000000c01000003fc0000042280000c040000040400000c2c8000042c8000000000000c01000003fc00000
        m.zmm[1] = 0xc000000040000000c04000000000000040a000003fa000003f00000000000000c000000040000000c04000000000000040a000003fa000003f000000
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x42280000c0a0000040a00000c2ce000042c8000040a00000bf8000004000000042280000c0a0000040a00000c2ce000042c8000040a00000bf80000040000000)

if __name__ == "__main__":
    unittest.main()

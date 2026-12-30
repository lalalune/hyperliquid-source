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
    def test_vpsignb_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x00\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x11f10d00f509f90511f10d00f509f90511f10d00f509f90511f10d00f509f905
        m.ymm[1] = 0xfb0400fd0200ff01fb0400fd0200ff01fb0400fd0200ff01fb0400fd0200ff01
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xeff10000f5000705eff10000f5000705eff10000f5000705eff10000f5000705)

if __name__ == "__main__":
    unittest.main()

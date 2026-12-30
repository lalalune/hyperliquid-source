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
    def test_vcvttsd2si_xmm(self):
        m = target.Machine(FakeImage(b"\xc5\xfb\x2c\xc1"))
        m.xmm[1] = int.from_bytes(target.struct.pack("<d", 3.5), "little")
        m.step(0x1000)
        self.assertEqual(m.regs[0] & 0xffffffff, 3)

if __name__ == "__main__":
    unittest.main()

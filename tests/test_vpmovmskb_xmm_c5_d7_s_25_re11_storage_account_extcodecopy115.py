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
    def test_vpmovmskb(self):
        m = target.Machine(FakeImage(b"\xc5\xf9\xd7\xc1"))
        m.xmm[1] = sum(0x80 << (8 * i) for i in range(0, 16, 2))
        m.step(0x1000)
        self.assertEqual(m.regs[0] & 0xffffffff, 0x5555)

if __name__ == "__main__":
    unittest.main()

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
    def test_vpmulld_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x40\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x20001869fffffffff00003039fffffff700000003fffffff9000186a0
        m.ymm[1] = 0xfffffffb00015b3800000003ffff2bcf00000006fffffffc0000000800030d40
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xfffffff611cef7c8fffffffdd8079117ffffffcafffffff4ffffffc8a817c800)

if __name__ == "__main__":
    unittest.main()

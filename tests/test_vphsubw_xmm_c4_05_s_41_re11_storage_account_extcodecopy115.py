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
    def test_vphsubw_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x69\x05\xc1"))
        m.xmm[2] = 0x80007000600050004000300020001
        m.xmm[1] = 0x32002bc025801f40190012c00c80064
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xff9cff9cff9cff9cffffffffffffffff)

if __name__ == "__main__":
    unittest.main()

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
    def test_vpunpckhbw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x6d\x68\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x71706f6e6d6c6b6a696867666564636261605f5e5d5c5b5a4dfe0180c80aff00
        m.ymm[1] = 0x726f706d6e6b6c696a67686566636461625f605d5e5b5c594dff007fc90afe01
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x72716f70706f6d6e6e6d6b6c6c6b696a62615f60605f5d5e5e5d5b5c5c5b595a)

if __name__ == "__main__":
    unittest.main()

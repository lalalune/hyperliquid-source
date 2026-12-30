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
    def test_vpunpcklwd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\xed\x61\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x10000f000e000d000c000b000a000900080007000600050004000300020001
        m.ymm[1] = 0x740073007200710070006f006e006d006c006b006a00690068006700660065
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x70000c006f000b006e000a006d000900680004006700030066000200650001)

if __name__ == "__main__":
    unittest.main()

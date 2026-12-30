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
    def test_vpshufhw_xmm(self):
        m = target.Machine(FakeImage(b"\xc5\xfa\x70\xc1\x1b"))
        m.xmm[1] = 0x880077006600550044003300220011
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x550066007700880044003300220011)

if __name__ == "__main__":
    unittest.main()

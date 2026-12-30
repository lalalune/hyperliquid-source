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
    def test_vpaddw_xmm(self):
        m = target.Machine(FakeImage(b"\xc5\xe9\xfd\xc1"))
        m.xmm[2] = 0xffffffffffffffffffffffffffffffff
        m.xmm[1] = 0x20002000200020002000200020002
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x10001000100010001000100010001)

if __name__ == "__main__":
    unittest.main()

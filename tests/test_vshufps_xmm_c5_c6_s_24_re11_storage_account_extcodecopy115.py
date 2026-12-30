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
    def test_vshufps_xmm(self):
        m = target.Machine(FakeImage(b"\xc5\xe8\xc6\xc1\x1b"))
        m.xmm[2] = 0x44444444333333332222222211111111
        m.xmm[1] = 0x88888888777777776666666655555555
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x55555555666666663333333344444444)

if __name__ == "__main__":
    unittest.main()

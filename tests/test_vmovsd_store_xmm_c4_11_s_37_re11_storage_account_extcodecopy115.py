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
    def test_vmovsd_store_xmm_c4_11(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x03\x11\xc1"))
        m.xmm[0] = 0x3ff8000000000000
        m.xmm[1] = 0x11223344556677880000000000000000
        m.step(0x1000)
        self.assertEqual(m.xmm[1], 0x11223344556677883ff8000000000000)

if __name__ == "__main__":
    unittest.main()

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
    def test_vpmultishiftqb_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xed\x28\x83\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x706050403020100383028201810080007060504030201003830282018100800
        m.ymm[1] = 0xfedcba98765432100123456789abcdeffedcba98765432100123456789abcdef
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x64c89021428408100123456789abcdef64c89021428408100123456789abcdef)

if __name__ == "__main__":
    unittest.main()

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
    def test_vmovaps_ymm_load(self):
        m = target.Machine(FakeImage(b"\xc5\xfc\x28\xc1"))
        m.ymm = [0] * 16
        m.ymm[1] = (0xaaaa << 128) | 0xbbbb
        m.step(0x1000)
        self.assertEqual(m.ymm[0], (0xaaaa << 128) | 0xbbbb)
        self.assertEqual(m.xmm[0], 0xbbbb)

if __name__ == "__main__":
    unittest.main()

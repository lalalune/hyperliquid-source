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
    def test_vfmaddsub132pd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\xed\x96\xc1"))
        m.ymm = [0] * 16
        m.ymm[0] = 0x4000000000000000400000000000000040000000000000004000000000000000
        m.ymm[2] = 0x4008000000000000400800000000000040080000000000004008000000000000
        m.ymm[1] = 0x4010000000000000401000000000000040100000000000004010000000000000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x4026000000000000401400000000000040260000000000004014000000000000)

if __name__ == "__main__":
    unittest.main()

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
    def test_vfnnmadd132pd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\xed\x9c\xc1"))
        m.ymm = [0] * 16
        m.ymm[0] = 0x40100000000000003fe0000000000000bff80000000000004000000000000000
        m.ymm[2] = 0x3ff8000000000000c01000000000000040000000000000004008000000000000
        m.ymm[1] = 0xc00000000000000040000000000000003fe00000000000004010000000000000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x4023000000000000c0140000000000004006000000000000c014000000000000)

if __name__ == "__main__":
    unittest.main()

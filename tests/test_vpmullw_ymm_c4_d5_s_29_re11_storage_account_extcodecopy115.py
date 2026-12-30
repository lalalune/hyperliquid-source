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
    def test_vpmullw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\xed\xd5\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x12c012c012c012c012c012c012c012c012c012c012c012c012c012c012c012c
        m.ymm[1] = 0x12c012c012c012c012c012c012c012c012c012c012c012c012c012c012c012c
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x5f905f905f905f905f905f905f905f905f905f905f905f905f905f905f905f90)

if __name__ == "__main__":
    unittest.main()

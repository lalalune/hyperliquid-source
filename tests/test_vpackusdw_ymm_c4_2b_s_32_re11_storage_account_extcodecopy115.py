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
    def test_vpackusdw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x2b\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x2a00010000ffffffff000000010000ffff00000064fffffffb00011170
        m.ymm[1] = 0x3039fffffffe000000020000fffe00000000fffffff70001388000000003
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x303900000002fffe002affff0000000100000000ffff0003ffff00640000ffff)

if __name__ == "__main__":
    unittest.main()

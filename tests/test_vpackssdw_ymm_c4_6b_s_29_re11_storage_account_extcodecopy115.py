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
    def test_vpackssdw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\xed\x6b\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x500000005000000050000000500000005000000050000000500000005
        m.ymm[1] = 0x70000000700000007000000070000000700000007000000c8fffffffb
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x700070007000700050005000500050007000700c8fffb0005000500050005)

if __name__ == "__main__":
    unittest.main()

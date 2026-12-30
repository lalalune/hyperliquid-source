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
    def test_vpaddsw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x6d\xed\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0xfff9000700007ffefffb000580007ffffff9000700007ffefffb000580007fff
        m.ymm[1] = 0x5fff90000000780007ffffffb00050005fff90000000780007ffffffb0005
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xfffe000000007fff80007fff80007ffffffe000000007fff80007fff80007fff)

if __name__ == "__main__":
    unittest.main()

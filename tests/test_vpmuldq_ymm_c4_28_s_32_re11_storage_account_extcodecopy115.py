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
    def test_vpmuldq_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x28\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x2fffe7961000000010000303900000009fffffffd00000007000186a0
        m.ymm[1] = 0x500015b3800000003ffff2bcffffffffa000000040000000800030d40
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xfffffffdee310838ffffffffd8079117fffffffffffffff400000004a817c800)

if __name__ == "__main__":
    unittest.main()

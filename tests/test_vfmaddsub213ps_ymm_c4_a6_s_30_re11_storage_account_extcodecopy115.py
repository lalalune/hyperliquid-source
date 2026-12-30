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
    def test_vfmaddsub213ps_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\xa6\xc1"))
        m.ymm = [0] * 16
        m.ymm[0] = 0x4000000040000000400000004000000040000000400000004000000040000000
        m.ymm[2] = 0x4040000040400000404000004040000040400000404000004040000040400000
        m.ymm[1] = 0x4080000040800000408000004080000040800000408000004080000040800000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x4120000040000000412000004000000041200000400000004120000040000000)

if __name__ == "__main__":
    unittest.main()

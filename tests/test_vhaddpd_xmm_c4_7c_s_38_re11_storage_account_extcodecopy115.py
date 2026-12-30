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
    def test_vhaddpd_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x69\x7c\xc1"))
        m.xmm[0] = 0x0
        m.xmm[2] = 0x40340000000000004024000000000000
        m.xmm[1] = 0x40000000000000003ff0000000000000
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x4008000000000000403e000000000000)

if __name__ == "__main__":
    unittest.main()

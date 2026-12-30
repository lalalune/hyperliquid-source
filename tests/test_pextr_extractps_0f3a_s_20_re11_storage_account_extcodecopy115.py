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
    def test_pextrb_lane(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x3a\x14\xc1\x02"))
        m.xmm[0] = 0x03020100
        m.step(0x1000)
        self.assertEqual(m.regs[1] & 0xFF, 0x02)
    def test_extractps_lane(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x3a\x17\xc1\x01"))
        m.xmm[0] = 0x11111111 | (0x22222222 << 32)
        m.step(0x1000)
        self.assertEqual(m.regs[1] & 0xFFFFFFFF, 0x22222222)

if __name__ == "__main__":
    unittest.main()

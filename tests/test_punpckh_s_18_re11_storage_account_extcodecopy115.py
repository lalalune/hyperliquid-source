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

def run(code, regs, cf=False):
    m = target.Machine(FakeImage(code))
    for i, v in regs.items():
        m.regs[i] = v
    m.cf = cf
    return m, m.step(0x1000)

class ThemeTests(unittest.TestCase):
    def test_punpckhbw_interleaves_high_bytes(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x68\xc1"))
        m.xmm[0] = int.from_bytes(bytes(range(16)), "little")
        m.xmm[1] = int.from_bytes(bytes(range(16, 32)), "little")
        m.step(0x1000)
        self.assertEqual(m.xmm[0], int.from_bytes(bytes([8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31]), "little"))
    def test_punpckhdq_interleaves_high_dwords(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x6a\xc1"))
        m.xmm[0] = (1 << 64) | (2 << 96)
        m.xmm[1] = (3 << 64) | (4 << 96)
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 1 | (3 << 32) | (2 << 64) | (4 << 96))

if __name__ == "__main__":
    unittest.main()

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
    def test_psubb_wraps_per_byte(self):
        m = target.Machine(FakeImage(b"\x66\x0f\xf8\xc1"))
        m.xmm[0] = int.from_bytes(bytes(range(16, 32)), "little")
        m.xmm[1] = int.from_bytes(bytes([16] * 16), "little")
        m.step(0x1000)
        self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(16)), "little"))
    def test_psubw_wraps_per_word(self):
        m = target.Machine(FakeImage(b"\x66\x0f\xf9\xc1"))
        m.xmm[0] = 0
        m.xmm[1] = 1
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFF, 0xFFFF)

if __name__ == "__main__":
    unittest.main()

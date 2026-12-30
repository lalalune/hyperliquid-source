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
    def test_cmpps_lt_predicate(self):
        m = target.Machine(FakeImage(b"\x0f\xc2\xc1\x01"))
        m.xmm[0] = 0x3F800000 | (0x40000000 << 32)
        m.xmm[1] = 0x40000000 | (0x3F800000 << 32)
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF)
    def test_cmpsd_eq_predicate(self):
        m = target.Machine(FakeImage(b"\xf2\x0f\xc2\xc1\x00"))
        m.xmm[0] = 0x3FF0000000000000 | (0x11 << 64)
        m.xmm[1] = 0x3FF0000000000000
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xFFFFFFFFFFFFFFFF | (0x11 << 64))

if __name__ == "__main__":
    unittest.main()

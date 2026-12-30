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
    def test_ucomiss_less_sets_cf(self):
        m = target.Machine(FakeImage(b"\x0f\x2e\xc1"))
        m.xmm[0] = 0x3F800000
        m.xmm[1] = 0x40000000
        m.step(0x1000)
        self.assertTrue(m.cf)
        self.assertFalse(m.zf)
    def test_comisd_equal_sets_zf(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x2f\xc1"))
        m.xmm[0] = 0x3FF0000000000000
        m.xmm[1] = 0x3FF0000000000000
        m.step(0x1000)
        self.assertTrue(m.zf)
        self.assertFalse(m.cf)

if __name__ == "__main__":
    unittest.main()

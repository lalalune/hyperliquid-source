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
    def test_bts_sets_bit_and_cf(self):
        m = target.Machine(FakeImage(b"\x0f\xab\xc1"))
        m.regs[1] = 0
        m.regs[0] = 5
        m.step(0x1000)
        self.assertEqual(m.regs[1] & 0xFFFFFFFF, 0x20)
        self.assertFalse(m.cf)
    def test_btc_complements_bit(self):
        m = target.Machine(FakeImage(b"\x0f\xbb\xc1"))
        m.regs[1] = 0x20
        m.regs[0] = 5
        m.step(0x1000)
        self.assertEqual(m.regs[1] & 0xFFFFFFFF, 0)
        self.assertTrue(m.cf)

if __name__ == "__main__":
    unittest.main()

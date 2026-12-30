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
    def test_sahf_loads_flags_from_ah(self):
        m, _ = run(b"\x9e", {0: 0xC100})
        self.assertTrue(m.sf)
        self.assertTrue(m.zf)
        self.assertTrue(m.cf)
        self.assertFalse(m.pf)
    def test_lahf_stores_flags_to_ah(self):
        m = target.Machine(FakeImage(b"\x9f"))
        m.zf, m.cf = True, True
        m.step(0x1000)
        self.assertEqual(m.regs[0] >> 8 & 0xFF, 0x43)

if __name__ == "__main__":
    unittest.main()

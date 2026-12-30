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
    def test_pushf_then_popf_roundtrip(self):
        m = target.Machine(FakeImage(b"\x9c"))
        m.cf, m.zf, m.sf = True, True, False
        m.step(0x1000)
        self.assertEqual(m.pop() & 0xC5, 0x41)
    def test_popf_loads_flags(self):
        m = target.Machine(FakeImage(b"\x9d"))
        m.push(0x882)
        m.step(0x1000)
        self.assertTrue(m.sf)
        self.assertTrue(m.of)
        self.assertFalse(m.cf)

if __name__ == "__main__":
    unittest.main()

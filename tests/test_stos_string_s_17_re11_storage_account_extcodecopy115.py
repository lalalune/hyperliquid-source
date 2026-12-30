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
    def test_stosb_stores_al(self):
        m = target.Machine(FakeImage(b"\xaa"))
        m.regs[7], m.regs[0] = m.regs[4], 0x5A
        m.step(0x1000)
        self.assertEqual(m.load(m.regs[4], 1), 0x5A)
        self.assertEqual(m.regs[7], m.regs[4] + 1)
    def test_rep_stosd_fills(self):
        m = target.Machine(FakeImage(b"\xf3\xab"))
        m.regs[7], m.regs[0], m.regs[1] = m.regs[4], 0x11223344, 2
        m.step(0x1000)
        self.assertEqual(m.load(m.regs[4], 4), 0x11223344)
        self.assertEqual(m.load(m.regs[4] + 4, 4), 0x11223344)
        self.assertEqual(m.regs[1], 0)

if __name__ == "__main__":
    unittest.main()

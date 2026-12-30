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
    def test_lodsb_loads_al(self):
        m = target.Machine(FakeImage(b"\xac"))
        m.regs[6] = m.regs[4]
        m.store(m.regs[6], 1, 0x7E)
        m.regs[0] = 0x1200
        m.step(0x1000)
        self.assertEqual(m.regs[0], 0x127E)
        self.assertEqual(m.regs[6], m.regs[4] + 1)
    def test_lodsd_loads_eax(self):
        m = target.Machine(FakeImage(b"\xad"))
        m.regs[6] = m.regs[4]
        m.store(m.regs[6], 4, 0x11223344)
        m.step(0x1000)
        self.assertEqual(m.regs[0], 0x11223344)

if __name__ == "__main__":
    unittest.main()

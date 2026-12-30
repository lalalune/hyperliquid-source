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
    def test_enter_level0(self):
        m = target.Machine(FakeImage(b"\xc8\x10\x00\x00"))
        rsp0, m.regs[5] = m.regs[4], 0x1234
        m.step(0x1000)
        self.assertEqual(m.regs[5], rsp0 - 8)
        self.assertEqual(m.regs[4], rsp0 - 8 - 0x10)
        self.assertEqual(m.load(m.regs[5], 8), 0x1234)
    def test_leave_restores_rbp(self):
        m = target.Machine(FakeImage(b"\xc9"))
        m.regs[5] = m.regs[4] - 0x20
        m.store(m.regs[5], 8, 0x5678)
        rsp0 = m.regs[5]
        m.step(0x1000)
        self.assertEqual(m.regs[5], 0x5678)
        self.assertEqual(m.regs[4], rsp0 + 8)

if __name__ == "__main__":
    unittest.main()

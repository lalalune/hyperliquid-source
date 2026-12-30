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
    def test_movsb_copies_and_advances(self):
        m = target.Machine(FakeImage(b"\xa4"))
        m.regs[6], m.regs[7] = m.regs[4], m.regs[4] + 0x100
        m.store(m.regs[6], 1, 0x42)
        m.step(0x1000)
        self.assertEqual(m.load(m.regs[4] + 0x100, 1), 0x42)
        self.assertEqual(m.regs[6], m.regs[4] + 1)
        self.assertEqual(m.regs[7], m.regs[4] + 0x101)
    def test_rep_movsb_counts_rcx(self):
        m = target.Machine(FakeImage(b"\xf3\xa4"))
        m.regs[6], m.regs[7], m.regs[1] = m.regs[4], m.regs[4] + 0x100, 3
        for i, v in enumerate(b"abc"):
            m.store(m.regs[6] + i, 1, v)
        m.step(0x1000)
        self.assertEqual(m.regs[1], 0)
        self.assertEqual(m.load(m.regs[4] + 0x100, 3), int.from_bytes(b"abc", "little"))

if __name__ == "__main__":
    unittest.main()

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

class ThemeTests(unittest.TestCase):
    def test_cpuid_zeroes(self):
        m = target.Machine(FakeImage(b"\x0f\xa2"))
        m.regs[0] = m.regs[1] = m.regs[2] = m.regs[3] = 9
        m.step(0x1000)
        self.assertEqual((m.regs[0], m.regs[1], m.regs[2], m.regs[3]), (0, 0, 0, 0))
    def test_wrmsr_rdmsr_roundtrip(self):
        m = target.Machine(FakeImage(b"\x0f\x30"))
        m.regs[1] = 0x10
        m.regs[0] = 7
        m.regs[2] = 0
        m.step(0x1000)
        self.assertEqual(m.msrs[0x10], 7)

if __name__ == "__main__":
    unittest.main()

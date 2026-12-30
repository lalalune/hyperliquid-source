import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_storage_cache_load115 as target  # noqa: E402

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
    def test_shld_eax_ebx_imm8(self):
        m, _ = run(b"\x0f\xa4\xd8\x04", {0: 0x12345678, 3: 0x9ABCDEF0})
        self.assertEqual(m.regs[0], 0x23456789)
    def test_shrd_eax_ebx_imm8(self):
        m, _ = run(b"\x0f\xac\xd8\x04", {0: 0x12345678, 3: 0xF0000000})
        self.assertEqual(m.regs[0], 0xF1234567)
    def test_shld_cl_zero_count_keeps_dest(self):
        m, _ = run(b"\x0f\xa5\xd8", {0: 0x12345678, 1: 0, 3: 0x9ABCDEF0})
        self.assertEqual(m.regs[0], 0x12345678)

if __name__ == "__main__":
    unittest.main()

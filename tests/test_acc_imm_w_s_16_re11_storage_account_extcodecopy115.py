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
    def test_or_eax_imm32(self):
        m, _ = run(b"\x0d\x00\x0f\x00\x00", {0: 0xF0})
        self.assertEqual(m.regs[0], 0xFF0)
    def test_xor_eax_imm32(self):
        m, _ = run(b"\x35\xff\x00\x00\x00", {0: 0xF0})
        self.assertEqual(m.regs[0], 0x0F)
    def test_sub_ax_imm16_preserves_upper(self):
        m, _ = run(b"\x66\x2d\x05\x00", {0: 0x12340010})
        self.assertEqual(m.regs[0], 0x1234000B)

if __name__ == "__main__":
    unittest.main()

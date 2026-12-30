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
    def test_add_al_imm8(self):
        m, _ = run(b"\x04\x05", {0: 0x10})
        self.assertEqual(m.regs[0] & 0xFF, 0x15)
    def test_adc_al_imm8_with_carry(self):
        m, _ = run(b"\x14\x05", {0: 0x10}, cf=True)
        self.assertEqual(m.regs[0] & 0xFF, 0x16)
    def test_sub_al_imm8(self):
        m, _ = run(b"\x2c\x05", {0: 0x10})
        self.assertEqual(m.regs[0] & 0xFF, 0x0B)

if __name__ == "__main__":
    unittest.main()

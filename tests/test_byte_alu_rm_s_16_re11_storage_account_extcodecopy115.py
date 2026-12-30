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
    def test_add_al_bl(self):
        m, _ = run(b"\x00\xd8", {0: 0x10, 3: 0x22})
        self.assertEqual(m.regs[0] & 0xFF, 0x32)
    def test_adc_al_bl_with_carry(self):
        m, _ = run(b"\x10\xd8", {0: 0x10, 3: 0x22}, cf=True)
        self.assertEqual(m.regs[0] & 0xFF, 0x33)
    def test_sbb_and_xor(self):
        m, _ = run(b"\x18\xd8", {0: 0x30, 3: 0x10}, cf=True)
        self.assertEqual(m.regs[0] & 0xFF, 0x1F)
        m, _ = run(b"\x30\xd8", {0: 0xF0, 3: 0x0F})
        self.assertEqual(m.regs[0] & 0xFF, 0xFF)

if __name__ == "__main__":
    unittest.main()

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
    def test_psrlw_imm8(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x71\xd0\x04"))
        m.xmm[0] = 0x00F0
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFF, 0x000F)
    def test_psraw_imm8_sign_extends(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x71\xe0\x04"))
        m.xmm[0] = 0x8000
        m.step(0x1000)
        self.assertEqual(m.xmm[0] & 0xFFFF, 0xF800)
    def test_pslldq_imm8_byte_shift(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x73\xf8\x02"))
        m.xmm[0] = 0x1122334455667788
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x1122334455667788 << 16)

if __name__ == "__main__":
    unittest.main()

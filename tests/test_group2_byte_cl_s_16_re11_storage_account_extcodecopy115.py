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
    def test_shl_al_imm8(self):
        m, _ = run(b"\xc0\xe0\x03", {0: 0x11})
        self.assertEqual(m.regs[0] & 0xFF, 0x88)
    def test_shl_al_1(self):
        m, _ = run(b"\xd0\xe0", {0: 0x41})
        self.assertEqual(m.regs[0] & 0xFF, 0x82)
    def test_shl_al_cl(self):
        m, _ = run(b"\xd2\xe0", {0: 0x11, 1: 2})
        self.assertEqual(m.regs[0] & 0xFF, 0x44)
    def test_rol_al_1(self):
        m, _ = run(b"\xc0\xc0\x01", {0: 0x81})
        self.assertEqual(m.regs[0] & 0xFF, 0x03)
        self.assertTrue(m.cf)

if __name__ == "__main__":
    unittest.main()

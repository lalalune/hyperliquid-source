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
    def test_bt_eax_ebx(self):
        m, _ = run(b"\x0f\xa3\xd8", {0: 0b1000, 3: 3})
        self.assertTrue(m.cf)
    def test_bts_and_btr(self):
        m, _ = run(b"\x0f\xab\xd8", {0: 0, 3: 5})
        self.assertEqual(m.regs[0], 0b100000)
        self.assertFalse(m.cf)
        m, _ = run(b"\x0f\xb3\xd8", {0: 0b100000, 3: 5})
        self.assertEqual(m.regs[0], 0)
        self.assertTrue(m.cf)
    def test_bt_eax_imm8(self):
        m, _ = run(b"\x0f\xba\xe0\x03", {0: 0b1000})
        self.assertTrue(m.cf)

if __name__ == "__main__":
    unittest.main()

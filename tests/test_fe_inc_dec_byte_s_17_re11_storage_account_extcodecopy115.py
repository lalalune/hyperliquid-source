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
    def test_inc_al_wraps_and_preserves_cf(self):
        m, _ = run(b"\xfe\xc0", {0: 0xFF}, cf=True)
        self.assertEqual(m.regs[0] & 0xFF, 0x00)
        self.assertTrue(m.zf)
        self.assertTrue(m.cf)
    def test_dec_bl(self):
        m, _ = run(b"\xfe\xcb", {3: 0x01})
        self.assertEqual(m.regs[3] & 0xFF, 0x00)
        self.assertTrue(m.zf)
    def test_fe_rejects_other_forms(self):
        m = target.Machine(FakeImage(b"\xfe\xd0"))
        with self.assertRaises(target.ToolError):
            m.step(0x1000)

if __name__ == "__main__":
    unittest.main()

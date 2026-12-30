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
    def test_cbw_preserves_upper(self):
        m, _ = run(b"\x66\x98", {0: 0x12340080})
        self.assertEqual(m.regs[0], 0x1234FF80)
    def test_cdq_sign_fills_edx(self):
        m, _ = run(b"\x99", {0: 0x80000000})
        self.assertEqual(m.regs[2], 0xFFFFFFFF)
    def test_cwd_preserves_upper(self):
        m, _ = run(b"\x66\x99", {0: 0x8000, 2: 0x12340000})
        self.assertEqual(m.regs[2], 0x1234FFFF)

if __name__ == "__main__":
    unittest.main()

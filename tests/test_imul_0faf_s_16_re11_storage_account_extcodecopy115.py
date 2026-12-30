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
    def test_imul_ebx_eax(self):
        m, _ = run(b"\x0f\xaf\xd8", {0: 0xFFFFFFFD, 3: 4})
        self.assertEqual(m.regs[3], 0xFFFFFFF4)
        self.assertFalse(m.cf)
    def test_imul_rbx_rax_overflow(self):
        m, _ = run(b"\x48\x0f\xaf\xd8", {0: 0x4000000000000000, 3: 4})
        self.assertTrue(m.cf)
        self.assertTrue(m.of)

if __name__ == "__main__":
    unittest.main()

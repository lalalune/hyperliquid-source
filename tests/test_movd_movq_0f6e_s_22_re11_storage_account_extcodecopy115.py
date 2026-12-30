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

class ThemeTests(unittest.TestCase):
    def test_movd_to_xmm_zero_extends(self):
        m = target.Machine(FakeImage(b"\x66\x0f\x6e\xc1"))
        m.regs[1] = 0xDEADBEEF
        m.xmm[0] = (1 << 100)
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xDEADBEEF)
    def test_movq_from_xmm(self):
        m = target.Machine(FakeImage(b"\x66\x48\x0f\x7e\xc1"))
        m.xmm[0] = 0x1122334455667788
        m.step(0x1000)
        self.assertEqual(m.regs[1], 0x1122334455667788)

if __name__ == "__main__":
    unittest.main()

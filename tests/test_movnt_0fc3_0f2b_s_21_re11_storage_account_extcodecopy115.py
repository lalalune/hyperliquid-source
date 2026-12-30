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
    def test_movnti_stores_gpr(self):
        m = target.Machine(FakeImage(b"\x0f\xc3\x0c\x24"))
        m.regs[1] = 0xDEADBEEF
        m.step(0x1000)
        self.assertEqual(m.load(m.regs[4], 4), 0xDEADBEEF)
    def test_movntps_stores_xmm(self):
        m = target.Machine(FakeImage(b"\x0f\x2b\x04\x24"))
        m.xmm[0] = 0x1122334455667788
        m.step(0x1000)
        self.assertEqual(m.load(m.regs[4], 16), 0x1122334455667788)

if __name__ == "__main__":
    unittest.main()

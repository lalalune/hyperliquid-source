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
    def test_cvtdq2pd_lanes(self):
        m = target.Machine(FakeImage(b"\xf3\x0f\xe6\xc1"))
        m.xmm[1] = 2 | (0xFFFFFFFF << 32)
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x4000000000000000 | (0xBFF0000000000000 << 64))
    def test_cvttpd2dq_truncates(self):
        m = target.Machine(FakeImage(b"\xf2\x0f\xe6\xc1"))
        m.xmm[1] = 0x3FF8000000000000 | (0xBFF8000000000000 << 64)
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 1 | (0xFFFFFFFF << 32))

if __name__ == "__main__":
    unittest.main()

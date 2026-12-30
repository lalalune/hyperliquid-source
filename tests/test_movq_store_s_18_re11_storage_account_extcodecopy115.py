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
    def test_movq_reg_from_xmm_low_qword(self):
        m = target.Machine(FakeImage(b"\x66\x0f\xd6\xc8"))
        m.xmm[1] = 0x1122334455667788 | (0x99 << 64)
        m.step(0x1000)
        self.assertEqual(m.regs[0], 0x1122334455667788)
    def test_movq_mem_from_xmm(self):
        m = target.Machine(FakeImage(b"\x66\x0f\xd6\x00"))
        m.regs[0] = m.regs[4]
        m.xmm[0] = 0x1122334455667788
        m.step(0x1000)
        self.assertEqual(m.load(m.regs[4], 8), 0x1122334455667788)

if __name__ == "__main__":
    unittest.main()

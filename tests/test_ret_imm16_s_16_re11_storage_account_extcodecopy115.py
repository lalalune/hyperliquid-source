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
    def test_ret_imm16(self):
        m = target.Machine(FakeImage(b"\xc2\x08\x00"))
        rsp0 = m.regs[4]
        m.push(0x401000)
        self.assertEqual(m.step(0x1000), 0x401000)
        self.assertEqual(m.regs[4], rsp0 + 8)

if __name__ == "__main__":
    unittest.main()

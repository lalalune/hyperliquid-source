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
    def test_cmpsb_equal_sets_zf(self):
        m = target.Machine(FakeImage(b"\xa6"))
        m.regs[6], m.regs[7] = m.regs[4], m.regs[4] + 0x100
        m.store(m.regs[6], 1, 0x42)
        m.store(m.regs[7], 1, 0x42)
        m.step(0x1000)
        self.assertTrue(m.zf)
    def test_repe_cmpsb_stops_at_mismatch(self):
        m = target.Machine(FakeImage(b"\xf3\xa6"))
        m.regs[6], m.regs[7], m.regs[1] = m.regs[4], m.regs[4] + 0x100, 4
        for i, v in enumerate(b"abxd"):
            m.store(m.regs[6] + i, 1, v)
        for i, v in enumerate(b"abcd"):
            m.store(m.regs[7] + i, 1, v)
        m.step(0x1000)
        self.assertFalse(m.zf)
        self.assertEqual(m.regs[1], 1)

if __name__ == "__main__":
    unittest.main()

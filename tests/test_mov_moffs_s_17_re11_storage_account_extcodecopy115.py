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
    def test_mov_moffs_store_and_load(self):
        probe = target.Machine(FakeImage(b"\x90"))
        addr = probe.regs[4]
        m = target.Machine(FakeImage(b"\xa3" + addr.to_bytes(8, "little")))
        m.regs[0] = 0x11223344
        m.step(0x1000)
        self.assertEqual(m.load(addr, 4), 0x11223344)
        m2 = target.Machine(FakeImage(b"\xa1" + addr.to_bytes(8, "little")))
        m2.store(addr, 4, 0x55667788)
        m2.step(0x1000)
        self.assertEqual(m2.regs[0], 0x55667788)
    def test_mov_al_moffs(self):
        probe = target.Machine(FakeImage(b"\x90"))
        addr = probe.regs[4]
        m = target.Machine(FakeImage(b"\xa0" + addr.to_bytes(8, "little")))
        m.store(addr, 1, 0x7E)
        m.regs[0] = 0x1200
        m.step(0x1000)
        self.assertEqual(m.regs[0], 0x127E)

if __name__ == "__main__":
    unittest.main()

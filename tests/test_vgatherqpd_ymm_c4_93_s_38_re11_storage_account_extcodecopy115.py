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
    def test_vgatherqpd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\xed\x93\x04\x08"))
        m.add_region(0x4000, 0x100)
        m.store(0x4000, 8, 100)
        m.store(0x4008, 8, 101)
        m.store(0x4010, 8, 102)
        m.store(0x4018, 8, 103)
        m.regs[0] = 0x4000
        m.ymm = [0] * 16
        m.ymm[1] = 0x18000000000000001000000000000000080000000000000000
        m.ymm[2] = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x67000000000000006600000000000000650000000000000064)
        self.assertEqual(m.ymm[2], 0)

if __name__ == "__main__":
    unittest.main()

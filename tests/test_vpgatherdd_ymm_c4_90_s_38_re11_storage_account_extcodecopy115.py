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
    def test_vpgatherdd_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x90\x04\x08"))
        m.add_region(0x4000, 0x100)
        m.store(0x4000, 4, 100)
        m.store(0x4004, 4, 101)
        m.store(0x4008, 4, 102)
        m.store(0x400c, 4, 103)
        m.store(0x4010, 4, 104)
        m.store(0x4014, 4, 105)
        m.store(0x4018, 4, 106)
        m.store(0x401c, 4, 107)
        m.regs[0] = 0x4000
        m.ymm = [0] * 16
        m.ymm[1] = 0x1c0000001800000014000000100000000c000000080000000400000000
        m.ymm[2] = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x6b0000006a000000690000006800000067000000660000006500000064)
        self.assertEqual(m.ymm[2], 0)

if __name__ == "__main__":
    unittest.main()

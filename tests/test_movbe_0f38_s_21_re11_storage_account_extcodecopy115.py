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
    def test_movbe_load_swaps(self):
        m = target.Machine(FakeImage(b"\x0f\x38\xf0\x04\x24"))
        m.store(m.regs[4], 4, 0x11223344)
        m.step(0x1000)
        self.assertEqual(m.regs[0] & 0xFFFFFFFF, 0x44332211)
    def test_movbe_store_swaps(self):
        m = target.Machine(FakeImage(b"\x0f\x38\xf1\x0c\x24"))
        m.regs[1] = 0x11223344
        m.step(0x1000)
        self.assertEqual(m.load(m.regs[4], 4), 0x44332211)

if __name__ == "__main__":
    unittest.main()

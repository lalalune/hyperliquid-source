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
    def test_vpaddw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\xed\xfd\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x19001800170016001500140013001200110010000f000e000d000c000b000a
        m.ymm[1] = 0x10000f000e000d000c000b000a000900080007000600050004000300020001
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x290027002500230021001f001d001b00190017001500130011000f000d000b)

if __name__ == "__main__":
    unittest.main()

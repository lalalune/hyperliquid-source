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
    def test_vaddps_ymm(self):
        m = target.Machine(FakeImage(b"\xc5\xec\x58\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = int.from_bytes(target.struct.pack("<8f", *([1.0] * 8)), "little")
        m.ymm[1] = int.from_bytes(target.struct.pack("<8f", *([2.0] * 8)), "little")
        m.step(0x1000)
        got = target.struct.unpack("<8f", m.ymm[0].to_bytes(32, "little"))
        self.assertEqual(got, tuple([3.0] * 8))

if __name__ == "__main__":
    unittest.main()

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
    def test_vmulss_xmm(self):
        m = target.Machine(FakeImage(b"\xc5\xea\x59\xc1"))
        m.xmm[2] = (0xabcdef << 32) | int.from_bytes(target.struct.pack("<f", 1.0), "little")
        m.xmm[1] = int.from_bytes(target.struct.pack("<f", 2.0), "little")
        m.step(0x1000)
        self.assertEqual(m.xmm[0] >> 32, 0xabcdef)
        self.assertEqual(target.struct.unpack("<f", (m.xmm[0] & 4294967295).to_bytes(4, "little"))[0], 1.0 * 2.0)

if __name__ == "__main__":
    unittest.main()

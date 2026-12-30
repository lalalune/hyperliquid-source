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
    def test_vmaxps_xmm(self):
        m = target.Machine(FakeImage(b"\xc5\xe8\x5f\xc1"))
        m.xmm[2] = int.from_bytes(target.struct.pack("<4f", *([1.0] * 4)), "little")
        m.xmm[1] = int.from_bytes(target.struct.pack("<4f", *([2.0] * 4)), "little")
        m.step(0x1000)
        got = target.struct.unpack("<4f", m.xmm[0].to_bytes(16, "little"))
        self.assertEqual(got, tuple([max(1.0, 2.0)] * 4))

if __name__ == "__main__":
    unittest.main()

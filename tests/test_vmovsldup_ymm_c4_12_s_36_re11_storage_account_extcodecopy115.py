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
    def test_vmovsldup_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x06\x12\xc1"))
        m.ymm = [0] * 16
        m.ymm[1] = 0x4108000040f0000040d0000040b000004090000040600000402000003fc00000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x40f0000040f0000040b0000040b0000040600000406000003fc000003fc00000)

if __name__ == "__main__":
    unittest.main()

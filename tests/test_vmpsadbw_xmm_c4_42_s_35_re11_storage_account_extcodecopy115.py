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
    def test_vmpsadbw_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x69\x42\xc1\x00"))
        m.xmm[2] = 0xf0e0d0c0b0a09080706050403020100
        m.xmm[1] = 0x69625b544d463f38312a231c150e0700
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xe800cc00b000940078005c00400024)

if __name__ == "__main__":
    unittest.main()

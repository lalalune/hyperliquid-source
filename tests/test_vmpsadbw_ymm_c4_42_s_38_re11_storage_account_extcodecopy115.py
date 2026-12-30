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
    def test_vmpsadbw_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe3\x6d\x42\xc1\x05"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201
        m.ymm[1] = 0x102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x2c002800240020002c00280024002000540058005c006000540058005c0060)

if __name__ == "__main__":
    unittest.main()

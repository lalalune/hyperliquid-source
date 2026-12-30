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
    def test_vpshufb_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\x00\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x71706f6e6d6c6b6a696867666564636261605f5e5d5c5b5a4dfe0180c80aff00
        m.ymm[1] = 0x1a191817161514ff1c131d121e111f100a090807060504800c030d020e010f00
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x6c6b6a69686766006e656f64706371625c5b5a4dfe0180005ec85f0a60ff6100)

if __name__ == "__main__":
    unittest.main()

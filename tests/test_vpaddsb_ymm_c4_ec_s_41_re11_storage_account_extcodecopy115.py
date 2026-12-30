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
    def test_vpaddsb_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe1\x6d\xec\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0xf30df40c9d6300ea16f50bce3200fd0302c040df2100f7092aff019c6400f905
        m.ymm[1] = 0x1ff01ff01ff0101ff01ff01ff0101ff00ff01ff01ffff0100fe02fd000501ff
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xf40cf50b9e6201eb15f60acf3101fe0202bf41de22fff60a2afd03996405fa04)

if __name__ == "__main__":
    unittest.main()

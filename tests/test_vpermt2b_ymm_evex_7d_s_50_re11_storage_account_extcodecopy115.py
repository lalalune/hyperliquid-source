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
    def test_vpermt2b_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x6d\x28\x7d\xc1"))
        m.ymm = [0] * 16
        m.ymm[0] = 0x61605f5e5d5c5b5a4dfe0180c80aff0061605f5e5d5c5b5a4dfe0180c80aff00
        m.ymm[2] = 0xb0c0a0d095a080f7f4011c8216400070b0c0a0d095a080f7f4011c821640007
        m.ymm[1] = 0xcfcecdcccbcac9c8cfcecdcccbcac9c8cfcecdcccbcac9c8cfcecdcccbcac9c8
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x5d5e5c5f5b5c5a61cf00ff5ac9cc004d5d5e5c5f5b5c5a61cf00ff5ac9cc004d)

if __name__ == "__main__":
    unittest.main()

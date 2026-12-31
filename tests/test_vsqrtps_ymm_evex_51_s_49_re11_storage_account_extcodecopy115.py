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
    def test_vsqrtps_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf1\x7c\x28\x51\xc1"))
        m.ymm = [0] * 16
        m.ymm[1] = 0x42c800003e800000418000004110000040000000408000003f80000000000000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x412000003f00000040800000404000003fb504f3400000003f80000000000000)

if __name__ == "__main__":
    unittest.main()

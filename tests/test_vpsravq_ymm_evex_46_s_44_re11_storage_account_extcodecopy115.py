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
    def test_vpsravq_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xed\x28\x46\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x174876e8000000000000000000fffffffe5ec47a000000000000000005
        m.ymm[1] = 0x3f000000000000000900000000000000010000000000000000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xffffffff2f623d000000000000000005)

if __name__ == "__main__":
    unittest.main()

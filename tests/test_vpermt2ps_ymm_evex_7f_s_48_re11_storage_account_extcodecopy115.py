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
    def test_vpermt2ps_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x6d\x28\x7f\xc1"))
        m.ymm = [0] * 16
        m.ymm[0] = 0x1a4ffffffff00000001fffe7960000186a000000000fffeee9000000005
        m.ymm[2] = 0x1f00000004000000110000001400000002000000050000000000000007
        m.ymm[1] = 0xfffffffe00000002fffffffd000000000000000500000001ffffffff
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0xfffe7960fffeee90fffe7960000000000000000100000005000001a4)

if __name__ == "__main__":
    unittest.main()

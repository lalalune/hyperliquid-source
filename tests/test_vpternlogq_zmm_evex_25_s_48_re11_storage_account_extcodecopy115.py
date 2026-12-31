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
    def test_vpternlogq_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\xed\x48\x25\xc1\x96"))
        m.zmm = [0] * 16
        m.zmm[0] = 0x174876e8000000000000000000fffffffe5ec47a000000000000000005000000174876e8000000000000000000fffffffe5ec47a000000000000000005
        m.zmm[2] = 0x50000000000000001ffffffffffffffff000000000000000000000000000000050000000000000001ffffffffffffffff
        m.zmm[1] = 0x33333333333333330f0f0f0f0f0f0f0f33333333333333330f0f0f0f0f0f0f0f33333333333333330f0f0f0f0f0f0f0f33333333333333330f0f0f0f0f0f0f0f
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x333333247b45db330f0f0f0f0f0f0f0acccccccd6df74932f0f0f0f0f0f0f0f5333333247b45db330f0f0f0f0f0f0f0acccccccd6df74932f0f0f0f0f0f0f0f5)

if __name__ == "__main__":
    unittest.main()

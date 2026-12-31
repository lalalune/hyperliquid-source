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
    def test_vpternlogq_xmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\xed\x08\x25\xc1\x96"))
        m.xmm[0] = 0xfffffffe5ec47a000000000000000005
        m.xmm[2] = 0x1ffffffffffffffff
        m.xmm[1] = 0x33333333333333330f0f0f0f0f0f0f0f
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0xcccccccd6df74932f0f0f0f0f0f0f0f5)

if __name__ == "__main__":
    unittest.main()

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
    def test_vpdpwssd_xmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x6d\x08\x52\xc1"))
        m.xmm[0] = 0xfffffffb0000000700000000000003e8
        m.xmm[2] = 0x40003800080007fff7fffff380064
        m.xmm[1] = 0x6fffb000200020002000200030002
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x4fffe00070001fffc00000258)

if __name__ == "__main__":
    unittest.main()

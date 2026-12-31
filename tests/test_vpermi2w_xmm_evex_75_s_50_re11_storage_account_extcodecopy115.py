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
    def test_vpermi2w_xmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xed\x08\x75\xc1"))
        m.xmm[0] = 0x1f00040011003f0014002800000007
        m.xmm[2] = 0x7ff9c0064000080007fff000afffb
        m.xmm[1] = 0x7d307d207d107d007d307d207d107d0
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x7d30000000a07d3000007d0fffb0007)

if __name__ == "__main__":
    unittest.main()

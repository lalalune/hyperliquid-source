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
    def test_vpermt2w_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xed\x48\x7d\xc1"))
        m.zmm = [0] * 16
        m.zmm[0] = 0xffd6002afed4012ccfc730390001ffff0007ff9c0064000080007fff000afffbffd6002afed4012ccfc730390001ffff0007ff9c0064000080007fff000afffb
        m.zmm[2] = 0xb000c000a000d0009000e0008000f001f00040011003f0014002800000007000b000c000a000d0009000e0008000f001f00040011003f0014002800000007
        m.zmm[1] = 0x7d307d207d107d007d307d207d107d007d307d207d107d007d307d207d107d007d307d207d107d007d307d207d107d007d307d207d107d007d307d207d107d0
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0xcfc7012c3039fed40001002affffffd6ffd60000000a07d3000007d0fffb0007cfc7012c3039fed40001002affffffd6ffd60000000a07d3000007d0fffb0007)

if __name__ == "__main__":
    unittest.main()

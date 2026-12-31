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
    def test_vrangeps_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\x75\x48\x50\xc2\x0e"))
        m.zmm = [0] * 16
        m.zmm[1] = 0x3f00000040e000003f0000003fc00000c0c00000bf8000003f80000042480000c0800000404000003e800000be80000040400000c00000003f80000040000000
        m.zmm[2] = 0x47f1205ac0b0000040d0000040b000008000000000000000501502f942c90000c06ccccd406ccccdbf0000003f000000c0200000bfc00000402000003fc00000
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0xbf000000c0b00000bf000000bfc000008000000080000000bf800000c2480000c06ccccdc0400000be800000be800000c0200000bfc00000bf800000bfc00000)

if __name__ == "__main__":
    unittest.main()

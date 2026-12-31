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
    def test_vrndscaleps_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\x7d\x48\x08\xc2\x00"))
        m.zmm = [0] * 16
        m.zmm[2] = 0x47f1205ac0b0000040d0000040b000008000000000000000501502f942c90000c06ccccd406ccccdbf0000003f000000c0200000bfc00000402000003fc00000
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x47f12080c0c0000040c0000040c000008000000000000000501502f942c80000c0800000408000008000000000000000c0000000c00000004000000040000000)

if __name__ == "__main__":
    unittest.main()

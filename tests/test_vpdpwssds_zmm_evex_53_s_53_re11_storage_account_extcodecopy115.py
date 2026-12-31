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
    def test_vpdpwssds_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x6d\x48\x53\xc1"))
        m.zmm = [0] * 16
        m.zmm[0] = 0xfffffffb000003e8800000007ffffffffffffffb000003e8800000007ffffffffffffffb000003e8800000007ffffffffffffffb000003e8800000007fffffff
        m.zmm[2] = 0x40003800080007fff7fffff38006400040003800080007fff7fffff38006400040003800080007fff7fffff38006400040003800080007fff7fffff380064
        m.zmm[1] = 0x6fffb0002000200020002000300020006fffb0002000200020002000300020006fffb0002000200020002000300020006fffb000200020002000200030002
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x4fffe03e88001fffc7ffffe6f00000004fffe03e88001fffc7ffffe6f00000004fffe03e88001fffc7ffffe6f00000004fffe03e88001fffc7ffffe6f)

if __name__ == "__main__":
    unittest.main()

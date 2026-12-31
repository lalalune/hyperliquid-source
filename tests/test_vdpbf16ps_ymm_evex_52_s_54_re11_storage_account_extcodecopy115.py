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
    def test_vdpbf16ps_ymm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x76\x28\x52\xc2"))
        m.ymm = [0] * 16
        m.ymm[0] = 0x3f4000003f0000003e80000000000000be800000bf000000bf400000bf800000
        m.ymm[1] = 0x40003f0042404200410040c040803f803f40428041804140410040003fc03f80
        m.ymm[2] = 0x40603e403ea03f003fe040403e203e803f603fc040203e003ee03f403fa04000
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x40fb000041fc0000420100003f60000042c0d000422400004088000040380000)

if __name__ == "__main__":
    unittest.main()

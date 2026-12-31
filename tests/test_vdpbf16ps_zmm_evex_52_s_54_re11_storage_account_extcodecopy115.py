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
    def test_vdpbf16ps_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x76\x48\x52\xc2"))
        m.zmm = [0] * 16
        m.zmm[0] = 0x403000004020000040100000400000003fe000003fc000003fa000003f8000003f4000003f0000003e80000000000000be800000bf000000bf400000bf800000
        m.zmm[1] = 0x40c040803f803f40428041804140410040003fc03f80420041c041804080404040003f0042404200410040c040803f803f40428041804140410040003fc03f80
        m.zmm[2] = 0x3fe040403e203e803f603fc040203e003ee03f403fa040003e603ec03f203f8040603e403ea03f003fe040403e203e803f603fc040203e003ee03f403fa04000
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x41ca00004036000042a480004204000040700000428580004148000040d0000040fb000041fc0000420100003f60000042c0d000422400004088000040380000)

if __name__ == "__main__":
    unittest.main()

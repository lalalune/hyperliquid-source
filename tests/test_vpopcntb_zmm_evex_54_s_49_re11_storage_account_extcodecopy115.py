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
    def test_vpopcntb_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\x7d\x48\x54\xc1"))
        m.zmm = [0] * 16
        m.zmm[1] = 0x61605f5e5d5c5b5a4dfe0180c80aff0061605f5e5d5c5b5a4dfe0180c80aff0061605f5e5d5c5b5a4dfe0180c80aff0061605f5e5d5c5b5a4dfe0180c80aff00
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x3020605050405040407010103020800030206050504050404070101030208000302060505040504040701010302080003020605050405040407010103020800)

if __name__ == "__main__":
    unittest.main()

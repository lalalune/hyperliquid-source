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
    def test_vprorvq_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf2\xed\x48\x14\xc1"))
        m.zmm = [0] * 16
        m.zmm[2] = 0x174876e8000000000000000000fffffffe5ec47a000000000000000005000000174876e8000000000000000000fffffffe5ec47a000000000000000005
        m.zmm[1] = 0x410000000000000040000000000000003f000000000000000100000000000000410000000000000040000000000000003f0000000000000001
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0xba43b74000000000000000000fffffffcbd88f40180000000000000020000000ba43b74000000000000000000fffffffcbd88f4018000000000000002)

if __name__ == "__main__":
    unittest.main()

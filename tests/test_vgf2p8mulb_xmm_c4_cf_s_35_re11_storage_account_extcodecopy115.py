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
    def test_vgf2p8mulb_xmm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x69\xcf\xc1"))
        m.xmm[2] = 0x3611ecc7a27d58330ee9c49f7a55300b
        m.xmm[1] = 0x5c01a64bf0953adf8429ce7318bd6207
        m.step(0x1000)
        self.assertEqual(m.xmm[0], 0x1111fc0d76e7449b79c4c8231cce8e31)

if __name__ == "__main__":
    unittest.main()

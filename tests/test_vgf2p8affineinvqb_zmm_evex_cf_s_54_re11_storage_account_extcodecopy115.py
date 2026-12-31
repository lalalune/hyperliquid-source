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
    def test_vgf2p8affineinvqb_zmm_evex(self):
        m = target.Machine(FakeImage(b"\x62\xf3\xf5\x48\xcf\xc2\x5a"))
        m.zmm = [0] * 16
        m.zmm[1] = 0x6e1b83c4d9052fa7b5026d9e41f8a3701c94f0a63d7e285b8f3a5c71e209b4d66e1b83c4d9052fa7b5026d9e41f8a3701c94f0a63d7e285b8f3a5c71e209b4d6
        m.zmm[2] = 0x94d0b7356a1e8c4259a2e6d81b0473fce8071f4a9c63d2b53c5a917e02d4b68994d0b7356a1e8c4259a2e6d81b0473fce8071f4a9c63d2b53c5a917e02d4b689
        m.step(0x1000)
        self.assertEqual(m.zmm[0], 0x9e04662c2263d4517dd4b997a6b46bf3abd737e15a7f4a9e2d9328a240fb75349e04662c2263d4517dd4b997a6b46bf3abd737e15a7f4a9e2d9328a240fb7534)

if __name__ == "__main__":
    unittest.main()

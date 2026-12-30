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
    def test_vgf2p8mulb_ymm(self):
        m = target.Machine(FakeImage(b"\xc4\xe2\x6d\xcf\xc1"))
        m.ymm = [0] * 16
        m.ymm[2] = 0x86613c17f2cda8835e3914efcaa5805b3611ecc7a27d58330ee9c49f7a55300b
        m.ymm[1] = 0xcb156fba045ea8f34d97e23c86d12b75c01a64bf0953adf8429ce7318bd6207
        m.step(0x1000)
        self.assertEqual(m.ymm[0], 0x72d9fcfed65f5ed1c10a42cefaf1c3aa1111fc0d76e7449b79c4c8231cce8e31)

if __name__ == "__main__":
    unittest.main()

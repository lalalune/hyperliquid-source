import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import transport_poll_shells_115 as target

class MovssWidthTests(unittest.TestCase):
    """F3 0F 10/11 is MOVSS (m32), F2 is MOVSD (m64), plain/66 is
    MOVUPS/MOVUPD (m128) (Intel SDM Vol. 2). This decoder gave the
    F3 form a 16-byte width, silently moving 12 extra bytes."""
    def width(self, code):
        return target.decode(bytes(code) + b"\x90" * 8, 0x1000).size
    def test_movss_is_4_bytes(self):
        self.assertEqual(self.width(b"\xf3\x0f\x10\x00"), 4)
        self.assertEqual(self.width(b"\xf3\x0f\x11\x00"), 4)
    def test_movsd_and_movups_widths_unchanged(self):
        self.assertEqual(self.width(b"\xf2\x0f\x10\x00"), 8)
        self.assertEqual(self.width(b"\xf2\x0f\x11\x00"), 8)
        self.assertEqual(self.width(b"\x0f\x10\x00"), 16)
        self.assertEqual(self.width(b"\x66\x0f\x11\x00"), 16)

if __name__ == "__main__":
    unittest.main()

import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import oi_price_gate_115 as target  # noqa: E402

class LahfSahfTests(unittest.TestCase):
    def decode(self, code):
        code = code + b"\x90" * 16
        return target.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
    def test_flag_byte_ops_decode(self):
        self.assertEqual(self.decode(b"\x9f").op, "lahf")
        self.assertEqual(self.decode(b"\x9e").op, "sahf")
        self.assertEqual(self.decode(b"\x9f").size, 1)
if __name__ == "__main__":
    unittest.main()

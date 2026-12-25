import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import book_insert_ring_115 as target  # noqa: E402

class ClcStcCmcTests(unittest.TestCase):
    def decode(self, code):
        code = code + b"\x90" * 16
        return target.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)

    def test_flag_ops_decode(self):
        self.assertEqual(self.decode(b"\xf8").op, "clc")
        self.assertEqual(self.decode(b"\xf9").op, "stc")
        self.assertEqual(self.decode(b"\xf5").op, "cmc")
        self.assertEqual(self.decode(b"\xf8").size, 1)

if __name__ == "__main__":
    unittest.main()

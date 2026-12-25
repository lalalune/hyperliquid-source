import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import open_order_threshold_115 as target  # noqa: E402

class OpenOrderCbw6698Tests(unittest.TestCase):
    def test_66_98_decodes_as_cbw_not_cwde(self):
        ins16 = target.decode_one(b"\x66\x98\x90\x90", 0, 0x1000)
        self.assertEqual(ins16.op, "cbw")
        ins32 = target.decode_one(b"\x98\x90\x90", 0, 0x1000)
        self.assertEqual(ins32.op, "cwde")
        ins64 = target.decode_one(b"\x66\x48\x98\x90\x90", 0, 0x1000)
        self.assertEqual(ins64.op, "cdqe")

if __name__ == "__main__":
    unittest.main()

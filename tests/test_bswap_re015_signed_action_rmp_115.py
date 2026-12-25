import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re015_signed_action_rmp_115 as target

class T(unittest.TestCase):
    """BSWAP r16 (66 0f c8+rd) has an undefined result (Intel SDM
    Vol. 2); this evaluator modelled it as a defined byte swap.
    It must be refused; BSWAP r32/r64 still work."""
    def dec(self, code):
        return target.decode(bytes(code) + b"\x90" * 16, 0x1000)
    def test_bswap_r16_refused(self):
        with self.assertRaises(Exception):
            self.dec(b"\x66\x0f\xc8")
    def test_bswap_r32_r64_work(self):
        self.assertEqual((self.dec(b"\x0f\xc8")["op"], self.dec(b"\x0f\xc8")["size"]), (0x0fc8, 32))
        self.assertEqual((self.dec(b"\x48\x0f\xc8")["op"], self.dec(b"\x48\x0f\xc8")["size"]), (0x0fc8, 64))
        self.assertEqual((self.dec(b"\x66\x48\x0f\xc8")["op"], self.dec(b"\x66\x48\x0f\xc8")["size"]), (0x0fc8, 64))

if __name__ == "__main__":
    unittest.main()

import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import staking_validator_nested_key115 as target  # noqa: E402

class TestOpcodeA9WidthTests(unittest.TestCase):
    def test_66_a9_decodes_2_byte_immediate_and_preserves_32_64_bit_forms(self):
        code16 = b"\x66\xa9\x00\x80\x90" + b"\x90" * 16
        ins16 = target.decode(lambda va, n: code16[va - 0x1000 : va - 0x1000 + n], 0x1000)
        self.assertEqual(ins16.op, "test")
        self.assertEqual(ins16.width, 2)
        self.assertEqual(ins16.size, 4)
        self.assertEqual(ins16.b[1] & 0xFFFF, 0x8000)

        code32 = b"\xa9\x01\x00\x00\x80" + b"\x90" * 16
        ins32 = target.decode(lambda va, n: code32[va - 0x1000 : va - 0x1000 + n], 0x1000)
        self.assertEqual(ins32.width, 4)
        self.assertEqual(ins32.size, 5)

        code64 = b"\x66\x48\xa9\x01\x00\x00\x00" + b"\x90" * 16
        ins64 = target.decode(lambda va, n: code64[va - 0x1000 : va - 0x1000 + n], 0x1000)
        self.assertEqual(ins64.width, 8)
        self.assertEqual(ins64.size, 7)

if __name__ == "__main__":
    unittest.main()

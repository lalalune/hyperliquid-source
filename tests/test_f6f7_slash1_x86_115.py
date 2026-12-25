import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as target  # noqa: E402

class Group3TestSlash1Tests(unittest.TestCase):
    def test_f6_and_f7_slash1_decode_as_test_imm(self):
        # F6 C8 80 = test al, 0x80 (ModRM 0xC8 has /reg = 1)
        c8 = b"\xf6\xc8\x80" + b"\x90" * 16
        ins8 = target.decode(lambda va, n: c8[va - 0x1000 : va - 0x1000 + n], 0x1000)
        self.assertEqual(ins8.op, "test")
        self.assertEqual(ins8.width, 1)
        self.assertEqual(ins8.size, 3)

        # F7 C8 00 00 00 80 = test eax, 0x80000000 (ModRM 0xC8 has /reg = 1)
        c32 = b"\xf7\xc8\x00\x00\x00\x80" + b"\x90" * 16
        ins32 = target.decode(lambda va, n: c32[va - 0x1000 : va - 0x1000 + n], 0x1000)
        self.assertEqual(ins32.op, "test")
        self.assertEqual(ins32.width, 4)
        self.assertEqual(ins32.size, 6)

if __name__ == "__main__":
    unittest.main()

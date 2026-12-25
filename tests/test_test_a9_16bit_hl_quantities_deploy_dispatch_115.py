import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hl_quantities_deploy_dispatch_115 as target  # noqa: E402


class TestOpcodeA9WidthTests(unittest.TestCase):
    def test_66_a9_decodes_2_byte_immediate_and_preserves_32_64_bit_forms(self):
        # 66 A9 00 80 90 = test ax, 0x8000 (4 bytes total, NOT 6 bytes!) followed by nop
        code16 = b"\x66\xa9\x00\x80\x90" + b"\x90" * 16
        ins16 = target.decode(lambda va, n: code16[va - 0x1000 : va - 0x1000 + n], 0x1000)
        self.assertEqual(ins16.op, "test")
        self.assertEqual(ins16.width, 2)
        self.assertEqual(ins16.size, 4)
        self.assertEqual(ins16.b[1] & 0xFFFF, 0x8000)

        # A9 01 00 00 80 = test eax, 0x80000001 (5 bytes)
        code32 = b"\xa9\x01\x00\x00\x80" + b"\x90" * 16
        ins32 = target.decode(lambda va, n: code32[va - 0x1000 : va - 0x1000 + n], 0x1000)
        self.assertEqual(ins32.width, 4)
        self.assertEqual(ins32.size, 5)

        # 66 48 A9 01 00 00 00 = REX.W beats 0x66 -> test rax, 1 (7 bytes: 66 48 A9 + imm32)
        code64 = b"\x66\x48\xa9\x01\x00\x00\x00" + b"\x90" * 16
        ins64 = target.decode(lambda va, n: code64[va - 0x1000 : va - 0x1000 + n], 0x1000)
        self.assertEqual(ins64.width, 8)
        self.assertEqual(ins64.size, 7)


if __name__ == "__main__":
    unittest.main()

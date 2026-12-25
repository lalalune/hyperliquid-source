"""84 /r without REX and reg 4-7 names ah/ch/dh/bh, not spl/bpl/sil/dil."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import node115_sub256_inplace_borrow as mod  # noqa: E402


class TestHighByteRegister(unittest.TestCase):
    def ops(self, code):
        rows = mod.decode(bytes.fromhex(code), 0x1000)
        return [(r["op"], r["operands"]) for r in rows]

    def test_legacy_high_byte_reg_field_is_refused(self):
        # test cl, ah ; test cl, bh ; test [rcx], dh
        for code in ("84e1", "84f9", "8431"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                self.ops(code)

    def test_rex_selects_the_low_byte_names(self):
        self.assertEqual(self.ops("4084e1"), [("test", ["cl", "spl"])])
        self.assertEqual(self.ops("4084f9"), [("test", ["cl", "dil"])])

    def test_plain_low_bytes_unchanged(self):
        self.assertEqual(self.ops("84c1"), [("test", ["cl", "al"])])
        self.assertEqual(self.ops("84db"), [("test", ["bl", "bl"])])

    def test_opcode_extension_field_is_not_a_register(self):
        self.assertEqual(self.ops("80e901"), [("sub", ["cl", 1])])    # /5 is SUB, not a byte register
        self.assertEqual(self.ops("4801f8"), [("add", ["rax", "rdi"])])


if __name__ == "__main__":
    unittest.main()

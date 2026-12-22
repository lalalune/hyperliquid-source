"""Regression tests for foundation_millis.decode_export label spelling."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import foundation_millis as fm


class DecodeExportLabelTests(unittest.TestCase):
    def test_canonical_label_accepted(self):
        output = "a <foo>:\n   a:\t90                   \tnop\n"
        self.assertEqual(fm.decode_export(output, 10, 11, b'\x90'),
                         {10: b'\x90'})

    def test_objdump_x86_64_label_with_unpadded_rows(self):
        # First two instructions of the node 115 RE-006 helper at 0x2762570,
        # exported with objdump -D -b binary -m i386:x86-64 --adjust-vma.
        output = ("0000000002762570 <.data>:\n"
                  " 2762570:\t55                   \tpush   %rbp\n"
                  " 2762571:\t41 57                \tpush   %r15\n")
        self.assertEqual(fm.decode_export(output, 0x2762570, 0x2762573,
                                          b'\x55\x41\x57'),
                         {0x2762570: b'\x55', 0x2762571: b'\x41\x57'})

    def test_label_must_match_cursor_and_width(self):
        # A padded x86-64 label has exactly sixteen digits.
        for label in ('000a', '00a', '0a', '0000000a', '0' * 14 + 'a',
                      '0' * 16 + 'a', '0' * 15 + 'b'):
            output = "%s <foo>:\n   a:\t90                   \tnop\n" % label
            with self.subTest(label=label):
                with self.assertRaisesRegex(
                        ValueError,
                        'Disassembly label does not name'):
                    fm.decode_export(output, 10, 11, b'\x90')


class RequireExactTests(unittest.TestCase):
    def test_require_requires_exact_bool_and_str(self):
        self.assertIsNone(fm.require(True, "ok"))
        with self.assertRaisesRegex(ValueError, "exact bool"):
            fm.require(1, "x")
        with self.assertRaisesRegex(ValueError, "exact bool"):
            fm.require("false", "x")
        with self.assertRaisesRegex(ValueError, "exact bool"):
            fm.require(True, 123)
        with self.assertRaisesRegex(ValueError, "checked fact"):
            fm.require(False, "checked fact")


class RequireSurrogate1945Test(unittest.TestCase):
    def test_require_refuses_surrogate_message_1945(self):
        # An exact str holding a lone surrogate passed the type
        # gate, so the refusal carried text that cannot be
        # written as UTF-8 instead of refusing the message.
        for ok in (True, False):
            with self.assertRaises(ValueError):
                fm.require(ok, '\ud800')
        fm.require(True, 'checked fact')

if __name__ == '__main__':
    unittest.main()

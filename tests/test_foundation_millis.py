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

    def test_leading_zero_label_refused(self):
        # Instruction and relocation rows already require canonical
        # hex; a zero-padded label address is not an objdump spelling
        # of the cursor and must not attest the same extent.
        for label in ('000a', '00a', '0a'):
            output = "%s <foo>:\n   a:\t90                   \tnop\n" % label
            with self.subTest(label=label):
                with self.assertRaisesRegex(
                        ValueError,
                        'Disassembly label does not name'):
                    fm.decode_export(output, 10, 11, b'\x90')


if __name__ == '__main__':
    unittest.main()

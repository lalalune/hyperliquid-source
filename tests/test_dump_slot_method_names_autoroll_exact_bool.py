"""Exact-bool tests for autoroll_header_slot (RE-001, node #115).

The AutoRollLogger LogHeader body at 0x6057000 returns when
this+0xb8 is null and otherwise calls wrapped slot 4. The model
spells that null/non-null predicate as a bool, so truthy/falsy
non-bool spellings must be refused rather than aliasing a present
or absent wrapped logger.
"""

import unittest

from tools.dump_slot_method_names_115 import autoroll_header_slot


class TestAutorollHeaderSlotExactBool(unittest.TestCase):
    def test_bool_spellings(self):
        self.assertEqual(autoroll_header_slot(True), 4)
        self.assertIsNone(autoroll_header_slot(False))

    def test_non_bool_spellings_refused(self):
        for value in (1, 0, 2, "false", "", [0], [], None, 2.0, 0.0):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    autoroll_header_slot(value)


if __name__ == "__main__":
    unittest.main()

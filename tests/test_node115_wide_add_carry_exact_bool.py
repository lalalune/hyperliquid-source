"""Exact-bool controls for the node #115 wide-add-carry digest gate."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import node115_wide_add_carry as subject


class WideAddCarryExactBool(unittest.TestCase):
    def test_non_bool_authenticate_refused_before_digest(self):
        # Falsy non-bools used to skip the SHA-256 gate entirely and
        # truthy non-bools aliased True; both spellings must refuse
        # before any digest/section work on the (bad) input.
        for authenticate in (0, None, [], '', 1, 'false'):
            with self.subTest(authenticate=authenticate):
                with self.assertRaisesRegex(ValueError, 'exact bool'):
                    subject.inspect(b'not node 115',
                                    authenticate=authenticate)

    def test_exact_bool_authenticate_unchanged(self):
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            subject.inspect(b'not node 115', authenticate=True)
        # False still disarms the gate and reaches section parsing,
        # which refuses the bad input on its own terms.
        with self.assertRaises(ValueError) as caught:
            subject.inspect(b'not node 115', authenticate=False)
        self.assertNotIn('exact bool', str(caught.exception))
        self.assertNotIn('digest mismatch', str(caught.exception))


if __name__ == '__main__':
    unittest.main()

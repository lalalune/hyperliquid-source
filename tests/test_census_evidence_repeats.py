"""Negative controls for the census repeat helpers in tools/census_evidence.py."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from census_evidence import (  # noqa: E402
    copies_registered_row, owned_repeat_extents, repeats_owned_window,
)


def window(wid, start, end, digest='a' * 64, **extra):
    return dict(id=wid, target='node115', start=start, end=end, target_body_sha256=digest, **extra)


class OwnedRepeatExtentsTests(unittest.TestCase):
    def extents(self, *windows):
        return owned_repeat_extents(ROOT, {'windows': list(windows)}, 'node115-mine-')

    def test_sole_own_window_is_a_repeat_extent(self):
        self.assertEqual(self.extents(window('node115-mine-10', 0x10, 0x20)), {(0x10, 0x20): 'a' * 64})

    def test_other_owner_partial_overlap_or_second_owner_is_not(self):
        self.assertEqual(self.extents(window('node115-other-10', 0x10, 0x20)), {})
        self.assertEqual(self.extents(window('node115-mine-10', 0x10, 0x20),
                                      window('node115-other-18', 0x18, 0x30)), {})
        self.assertEqual(self.extents(window('node115-other-0', 0x0, 0x40),
                                      window('node115-mine-10', 0x10, 0x20)), {})
        self.assertEqual(self.extents(window('node115-mine-10', 0x10, 0x20),
                                      window('node115-other-10', 0x10, 0x20)), {})
        # An adjacent window does not overlap.
        self.assertEqual(self.extents(window('node115-other-0', 0x0, 0x10),
                                      window('node115-mine-10', 0x10, 0x20)), {(0x10, 0x20): 'a' * 64})

    def test_other_targets_and_empty_prefix(self):
        self.assertEqual(self.extents(window('node115-mine-10', 0x10, 0x20),
                                      dict(window('x', 0x0, 0x40), target='node94')), {(0x10, 0x20): 'a' * 64})
        with self.assertRaises(ValueError):
            owned_repeat_extents(ROOT, {'windows': []}, '')

    def test_row_must_match_extent_and_any_stated_target_digest(self):
        repeats = {(0x10, 0x20): 'a' * 64}
        self.assertTrue(repeats_owned_window(repeats, {}, 0x10, 0x20))
        self.assertTrue(repeats_owned_window(repeats, {'target_body_sha256': 'a' * 64}, 0x10, 0x20))
        self.assertFalse(repeats_owned_window(repeats, {}, 0x10, 0x21))
        self.assertFalse(repeats_owned_window(repeats, {}, 0x11, 0x20))
        for key in ('target_body_sha256', 'target_sha256', 'placed_sha256'):
            self.assertFalse(repeats_owned_window(repeats, {key: 'b' * 64}, 0x10, 0x20))


class CopiesRegisteredRowTests(unittest.TestCase):
    def test_only_a_verbatim_copy(self):
        owner = window('node115-mine-10', 0x10, 0x20, source={'body_sha256': 'c' * 64},
                       prior_candidate={'evidence': 'p'})
        bare = {k: v for k, v in owner.items() if k != 'prior_candidate'}
        self.assertTrue(copies_registered_row(dict(owner), owner))
        self.assertTrue(copies_registered_row(dict(bare), owner))
        self.assertFalse(copies_registered_row(dict(bare, end=0x21), owner))
        self.assertFalse(copies_registered_row(dict(bare, id='node115-other-10'), owner))
        self.assertFalse(copies_registered_row(dict(bare, extra=1), owner))
        self.assertFalse(copies_registered_row(dict(bare), None))


if __name__ == '__main__':
    unittest.main()

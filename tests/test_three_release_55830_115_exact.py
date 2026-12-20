"""Exact holder field-set guards for the three-release model."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import three_release_55830_115 as subject


def holder(**over):
    base = {"+0x28": None, "+0x18": None, "+0x08": None}
    base.update(over)
    return base


class ExactHolderTests(unittest.TestCase):
    def test_missing_field_refused_before_release(self):
        first = subject.RefCounted("a", 1, 1)
        bad = holder(**{"+0x28": first})
        del bad["+0x08"]
        with self.assertRaisesRegex(ValueError, "exactly"):
            subject.teardown(bad)
        self.assertEqual((first.low, first.high), (1, 1))

    def test_extra_field_refused_before_release(self):
        first = subject.RefCounted("a", 1, 1)
        extra = subject.RefCounted("x", 1, 1)
        bad = holder(**{"+0x28": first, "+0x00": extra})
        with self.assertRaisesRegex(ValueError, "exactly"):
            subject.teardown(bad)
        self.assertEqual((first.low, first.high), (1, 1))
        self.assertEqual((extra.low, extra.high), (1, 1))

    def test_exact_holder_still_tears_down(self):
        ref = subject.RefCounted("a", 1, 1)
        events = subject.teardown(holder(**{"+0x28": ref}))
        self.assertEqual(events, [("destructor", "a"), ("deleter", "a")])


if __name__ == "__main__":
    unittest.main()

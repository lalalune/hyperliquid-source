"""Tests for strict-hex-width in tools/action_wire_variant_dispatch_crosswalk_115.py.

Fixed-width hex fields used ``f"{value:016x}"``-style formatting,
which silently widens when the value does not fit (``f"{0x1ff:02x}"``
is ``'1ff'``) and renders negatives with a sign inside the width
(``f"{-1:08x}"`` is ``'-0000001'``). The evidence row then no longer
has the fixed-width shape its readers and comparisons assume, and an
out-of-range value is recorded as if it were a valid field instead of
being refused. The fix validates ``type(value) is int`` and
``0 <= value < 16**width`` before formatting; in-range values format
identically (positive controls). Source is checked by text so
module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/action_wire_variant_dispatch_crosswalk_115.py'
SITES = 1
SPECS = ['02x']

def new(value, spec):
    width = int(spec[1:-1])
    return (format(value, spec)
            if type(value) is int and 0 <= value < 16 ** width
            else (_ for _ in ()).throw(
                ValueError("strict-hex-width: value does not fit " + spec)))

class StrictHexWidthTest(unittest.TestCase):
    def test_guard_present_at_every_site(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("strict-hex-width"), SITES)
        for spec in SPECS:
            self.assertIn("value does not fit " + spec, src)

    def test_in_range_positive_controls(self):
        for spec in SPECS:
            width = int(spec[1:-1])
            for value in (0, 1, 16 ** width - 1):
                self.assertEqual(new(value, spec), format(value, spec))
                self.assertEqual(len(new(value, spec)), width)

    def test_overflow_negative_bool_refused(self):
        for spec in SPECS:
            width = int(spec[1:-1])
            # old: silently widens past the fixed width / signs inside it
            self.assertGreater(len(format(16 ** width, spec)), width)
            with self.assertRaises(ValueError):
                new(16 ** width, spec)
            with self.assertRaises(ValueError):
                new(-1, spec)
            with self.assertRaises(ValueError):
                new(True, spec)

if __name__ == "__main__":
    unittest.main()

"""Exact-type controls for tools/node115_rlp_flag_pair.py.

The capture is pinned by digest and section extents are native
dword/qword fields, so mutable buffers, bool/int-subclass/float
addresses, and inexact section rows must refuse with ValueError
instead of aliasing the pinned evidence or crashing raw. Valid
extents and GNU rows keep their previous answers.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node115_rlp_flag_pair as pair  # noqa: E402


class _Str(str):
    pass


class _Int(int):
    pass


def section(**extra):
    row = dict(type=1, flags=4, address=0, offset=0, size=4)
    row.update(extra)
    return row


class BodyTests(unittest.TestCase):
    def test_valid_extent_unchanged(self):
        self.assertEqual(
            pair.body(b"\x00\x01\x02\x03", [section()], 1, 3), b"\x01\x02")

    def test_inexact_addresses_refused(self):
        for start, end in ((True, 2), (_Int(1), 3), (0.0, 2), (-1, 2),
                           (0, 1 << 64)):
            with self.subTest(start=start, end=end):
                with self.assertRaises(ValueError):
                    pair.body(b"\x00\x01\x02\x03", [section()], start, end)

    def test_mutable_capture_refused(self):
        for data in (bytearray(b"\x00\x01\x02\x03"),
                     memoryview(b"\x00\x01\x02\x03")):
            with self.assertRaises(ValueError):
                pair.body(data, [section()], 1, 3)
        with self.assertRaises(ValueError):
            pair.facts(bytearray(10))

    def test_inexact_section_rows_refused(self):
        cases = (
            [section(address=False, offset=False, size=True)],
            [section(flags=4.0)],
            [section(type=_Int(1))],
            [section(size=1 << 64)],
            [section(offset=-1)],
            (section(),),
        )
        for secs in cases:
            with self.subTest(secs=secs):
                with self.assertRaises(ValueError):
                    pair.body(b"\x00\x01\x02\x03", secs, 0, 1)

    def test_extent_outside_capture_refused(self):
        with self.assertRaises(ValueError):
            pair.body(b"\x00\x01", [section(offset=10)], 0, 2)


class GnuRowsTests(unittest.TestCase):
    def test_valid_rows_unchanged(self):
        self.assertEqual(pair.gnu_rows("  100:\t90 \tnop\n"), [(256, "90")])

    def test_inexact_text_refused(self):
        for text in (_Str("  100:\t90 \tnop\n"), b"  100:\t90 \tnop\n", None):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    pair.gnu_rows(text)


if __name__ == "__main__":
    unittest.main()

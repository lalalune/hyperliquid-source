import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-agy-exchange-relocation-fields/verify.py'
MARKER = 'repr(sorted('
ABSENT = 'sorted(rels, key=lambda r: r["offset"])'
def field_key(f):
    return (f["offset"], repr(sorted(f.items())))
class SortedOffsetTieTest(unittest.TestCase):
    def test_fix_marker_present_and_old_pattern_gone(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn(MARKER, src)
        self.assertNotIn(ABSENT, src)
    def test_same_offset_order_is_input_independent(self):
        # Positive control: two relocations share offset 8; sorting by offset
        # alone preserves .rela input order (order-dependent), while the
        # full-identity key gives the same order for either input order.
        fields = [dict(offset=8, width=4, kind=2, addend=-4, symbol="b"),
                  dict(offset=8, width=4, kind=1, addend=0, symbol="a"),
                  dict(offset=0, width=4, kind=9, addend=0, symbol="z")]
        self.assertNotEqual(sorted(fields, key=lambda f: f["offset"]),
                            sorted(list(reversed(fields)), key=lambda f: f["offset"]))
        self.assertEqual(sorted(fields, key=field_key),
                         sorted(list(reversed(fields)), key=field_key))
        self.assertEqual(sorted(fields, key=field_key)[0]["symbol"], "z")
if __name__ == "__main__":
    unittest.main()

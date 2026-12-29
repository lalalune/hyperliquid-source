import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import out_buffer_owner_static as m


class TripleGeometryTests(unittest.TestCase):
    def test_should_free_spellings_refused(self):
        for cap in (True, False, 0.0, 1.0, -1, 1 << 64, "32"):
            with self.assertRaises(ValueError, msg=cap):
                m.should_free(cap)
        self.assertFalse(m.should_free(0))
        self.assertFalse(m.should_free(0x8000000000000000))
        self.assertTrue(m.should_free(0x20))

    def test_inline_prefill_geometry(self):
        events = []
        self.assertEqual(m.inline_prefill(0x1a, events), (0x1a, 0x1a))
        self.assertEqual(events, [("alloc", 0x1a), ("copy", 0x1a)])
        for size in (-5, True, 1.0, 1 << 64):
            with self.assertRaises(ValueError, msg=size):
                m.inline_prefill(size, [])

    def test_store_into_entry_geometry(self):
        stored, freed = m.store_into_entry(
            (0x20, 0x5000, 0x1c), (0x40, 0x9000, 0x05))
        self.assertEqual((stored, freed), ((0x40, 0x9000, 0x05),
                                           (0x5000, 0x20)))
        for old, new in [((0x20, 0x5000, 0x21), (0x40, 0x9000, 5)),
                         ((0x20, 0x5000, 0x1c), (0x40, 0x9000, 0x41)),
                         ((True, 0x5000, 0), (0x40, 0x9000, 5)),
                         ([0x20, 0x5000, 0], (0x40, 0x9000, 5)),
                         ((0x20, 0x5000), (0x40, 0x9000, 5))]:
            with self.assertRaises(ValueError, msg=(old, new)):
                m.store_into_entry(old, new)
        # Sentinel capacities spell no allocation: not freed.
        _, freed = m.store_into_entry(
            (0x8000000000000000, 0x1, 0), (0x40, 0x9000, 5))
        self.assertIsNone(freed)


if __name__ == "__main__":
    unittest.main()

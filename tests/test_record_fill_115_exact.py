"""Mapping-shape guards for the record-fill model."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import record_fill_115 as subject


def fresh_dst(gate=0):
    return {0x58: 0, 0x60: 0xDEAD, 0x70: 0, 0x7C: 0, 0x7D: 0,
            0x7F: 0, 0x134: gate}


class MappingShapeTests(unittest.TestCase):
    def test_list_src_refused(self):
        src = [0] * 0x100
        src[0xD8] = 5
        dst = fresh_dst()
        with self.assertRaisesRegex(ValueError, "mappings"):
            subject.record_fill(src, dst, 9, None)
        self.assertEqual(dst, fresh_dst())

    def test_sequence_dst_refused_untouched(self):
        for dst in ([0] * 0x200, tuple([0] * 0x200), "x" * 0x200):
            with self.subTest(kind=type(dst).__name__):
                with self.assertRaisesRegex(ValueError, "mappings"):
                    subject.record_fill({0xD8: 5}, dst, 9, None)

    def test_mapping_still_fills(self):
        dst = fresh_dst()
        subject.record_fill({0xD8: 5}, dst, 9, None)
        self.assertEqual((dst[0x58], dst[0x70]), (5, 9))


if __name__ == "__main__":
    unittest.main()

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_iterator_seek115 as m


class _I(int):
    def __and__(self, other):
        return 0


class PayloadOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for cf_id in (True, _I(5), "1", 1.0, None):
            with self.assertRaises(ValueError, msg=repr(cf_id)):
                m.build_iterator_seek_payload(cf_id, b"k")
        # Falsy non-buffers were silently omitted as "empty" bounds.
        for bound in ([], 0, False, "", None):
            with self.assertRaises(ValueError, msg=repr(bound)):
                m.build_iterator_seek_payload(1, b"k", lower_bound=bound)
            with self.assertRaises(ValueError, msg=repr(bound)):
                m.build_iterator_seek_payload(1, b"k", upper_bound=bound)

    def test_well_formed_preserved(self):
        self.assertEqual(
            m.build_iterator_seek_payload(1, b"k").hex(),
            "300000000000000001000000016b")
        self.assertEqual(
            m.build_iterator_seek_payload(1, b"k", b"L", b"U").hex(),
            "f00000000000000001000000016b014c0155")
        # Empty bounds omitted; bytearray bound and u32 cf wrap kept.
        self.assertEqual(
            m.build_iterator_seek_payload(1, b"k", bytearray(b"L")).hex(),
            "700000000000000001000000016b014c")
        self.assertEqual(
            m.build_iterator_seek_payload((1 << 32) + 1, b"k").hex(),
            "300000000000000001000000016b")


if __name__ == "__main__":
    unittest.main()

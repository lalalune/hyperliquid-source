import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_multiget115 as m


class _I(int):
    def __and__(self, other):
        return 0


class CfIdOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for cf_id in (True, _I(5), "1", 1.0, None, b"\x01"):
            with self.assertRaises(ValueError, msg=repr(cf_id)):
                m.build_multiget_payload([cf_id], [b"k"])

    def test_well_formed_preserved(self):
        payload = m.build_multiget_payload([0, 1], [b"key1", b"key2"])
        self.assertEqual(payload, m.build_multiget_payload(
            [0, 1], [b"key1", b"key2"]))
        self.assertIn(b"\x01\x00\x00\x00", payload)
        # Wide exact cf_id still wraps to u32 as before.
        self.assertEqual(
            m.build_multiget_payload([(1 << 32) + 1], [b"k"]),
            m.build_multiget_payload([1], [b"k"]))


if __name__ == "__main__":
    unittest.main()

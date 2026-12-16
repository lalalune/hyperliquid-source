"""Exact-input guards for tools/twap_order_signing_dispatch_115.py.

The verifier hashes the target for identity and then reads
sections from the same buffer, so the buffer must be exact
bytes (not a mutable/lying alias) and the identity flag an
exact bool (0/[] must not silently skip the identity check).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import twap_order_signing_dispatch_115 as subject


class ExactInputTests(unittest.TestCase):
    def test_fake_data_refused_before_size(self):
        class Lying(bytes):
            pass

        for bad in (bytearray(b""), memoryview(b""), Lying(b""),
                    "data", None):
            with self.assertRaisesRegex(subject.EvidenceError,
                                        "exact bytes"):
                subject.verify(bad)

    def test_non_bool_identity_flag_refused(self):
        for bad in (0, 1, [], "no", None):
            with self.assertRaisesRegex(subject.EvidenceError,
                                        "exact bool"):
                subject.verify(b"", check_identity=bad)

    def test_genuine_inputs_reach_size_check(self):
        with self.assertRaisesRegex(subject.EvidenceError,
                                    "target size"):
            subject.verify(b"", check_identity=True)
        with self.assertRaisesRegex(subject.EvidenceError,
                                    "target size"):
            subject.verify(b"", check_identity=False)


if __name__ == "__main__":
    unittest.main()

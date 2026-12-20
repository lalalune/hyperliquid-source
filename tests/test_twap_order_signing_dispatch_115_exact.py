"""Exact-shape guards for the twap signing-dispatch verifier."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import twap_order_signing_dispatch_115 as subject


class ExactShapeTests(unittest.TestCase):
    def test_non_bool_identity_flag_refused(self):
        for bad in ("no", 0, 1, None, []):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                        subject.EvidenceError, "exact bool"):
                    subject.verify(b"x", check_identity=bad)

    def test_non_bytes_image_refused(self):
        for bad in ("x" * subject.TARGET_SIZE,
                    memoryview(b"\x00" * subject.TARGET_SIZE),
                    [0] * subject.TARGET_SIZE):
            with self.subTest(kind=type(bad).__name__):
                with self.assertRaisesRegex(
                        subject.EvidenceError, "exact bytes"):
                    subject.verify(bad)

    def test_exact_shapes_reach_identity_gate(self):
        with self.assertRaisesRegex(subject.EvidenceError, "target size"):
            subject.verify(b"x", check_identity=True)
        with self.assertRaisesRegex(subject.EvidenceError, "target SHA-256"):
            subject.verify(bytearray(subject.TARGET_SIZE))


if __name__ == "__main__":
    unittest.main()

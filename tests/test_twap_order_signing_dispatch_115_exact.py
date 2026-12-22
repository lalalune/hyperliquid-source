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


class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        for condition in (1, 0, 'false', '', None, [1]):
            with self.subTest(condition=condition):
                with self.assertRaisesRegex(
                        subject.EvidenceError, 'exact bool'):
                    subject.require(condition, 'checked fact')
        for message in (123, None, b'x'):
            with self.subTest(message=message):
                with self.assertRaisesRegex(
                        subject.EvidenceError, 'exact str'):
                    subject.require(True, message)
        subject.require(True, 'checked fact')
        with self.assertRaisesRegex(subject.EvidenceError, 'checked fact'):
            subject.require(False, 'checked fact')

    def test_require_message_must_render_as_utf8(self):
        # A lone surrogate is exact str, but a refusal carrying it
        # cannot be printed as UTF-8 evidence; it must refuse with
        # a renderable message on both paths, not mask the fact
        # behind a codec crash when the error is rendered.
        for condition in (True, False):
            with self.subTest(condition=condition):
                with self.assertRaisesRegex(
                        subject.EvidenceError, 'UTF-8 encodable') as ctx:
                    subject.require(condition, 'bad \ud800 fact')
                str(ctx.exception).encode('utf-8')
        subject.require(True, 'checked \u00e9 fact')


if __name__ == "__main__":
    unittest.main()

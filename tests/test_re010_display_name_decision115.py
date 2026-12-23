import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re010_display_name_decision115 as subject


class DisplayNameDecisionEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if (
            not subject.TARGET.is_file()
            or subject.TARGET.stat().st_size != subject.TARGET_SIZE
        ):
            raise unittest.SkipTest("materialized node115 required")
        cls.data = subject.TARGET.read_bytes()

    def test_authenticated_target_bodies_windows_and_vectors(self):
        metrics = subject.verify(self.data)
        self.assertEqual(metrics["body_bytes"], 1124)
        self.assertEqual(metrics["selected_windows"], 2)
        self.assertEqual(metrics["branch_vectors"], 14)

    def test_wrong_target_digest_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "wrong node115 digest"):
            subject.verify_binary(self.data, "0" * 64)

    def test_changed_body_is_rejected_after_digest_update(self):
        mutant = bytearray(self.data)
        mutant[subject.CORE[0] + 0x100] ^= 1
        mutant = bytes(mutant)
        with self.assertRaisesRegex(ValueError, "wrong core FDE body"):
            subject.verify_binary(mutant, hashlib.sha256(mutant).hexdigest())

    def test_changed_window_is_rejected(self):
        mutant = bytearray(self.data)
        mutant[subject.WINDOWS[1][1]] ^= 1
        with self.assertRaisesRegex(ValueError, "wrong selected window"):
            subject.verify_windows(bytes(mutant))

    def test_changed_vector_is_rejected(self):
        text = subject.VECTORS.read_text(encoding="ascii")
        lines = text.splitlines()
        lines[2] = lines[2].replace("\tempty\t", "\tunique\t", 1)
        with self.assertRaisesRegex(ValueError, "branch-vector mismatch"):
            subject.verify_vectors("\n".join(lines) + "\n")


class ClassifyExactTypeTests(unittest.TestCase):
    """No materialized node115 needed: classify is a pure decision."""

    def test_valid_decisions_unchanged(self):
        self.assertEqual(
            subject.classify(10, False, True),
            ("prior_rejection", "15", "288", "none"),
        )
        self.assertEqual(
            subject.classify(101, False, False),
            ("wrapper_limit", "15", "344", "none"),
        )
        self.assertEqual(
            subject.classify(0, False, False), ("empty", "14", "418", "erase")
        )
        self.assertEqual(
            subject.classify(10, True, False),
            ("duplicate", "15", "228", "none"),
        )
        self.assertEqual(
            subject.classify(10, False, False), ("unique", "14", "418", "upsert")
        )

    def test_non_u64_length_rejected(self):
        for bad in (True, False, 3.5, -1, 1 << 64, "10", None):
            with self.subTest(length=bad):
                with self.assertRaisesRegex(ValueError, "exact u64"):
                    subject.classify(bad, False, False)

    def test_non_bool_predicates_rejected(self):
        for duplicate, blocked in (("yes", False), (0, 0), (False, 1), (None, False)):
            with self.subTest(duplicate=duplicate, blocked=blocked):
                with self.assertRaisesRegex(ValueError, "exact booleans"):
                    subject.classify(10, duplicate, blocked)


class VerifyExactTypeTests(unittest.TestCase):
    """No materialized node115 needed: exact-type gates run first."""

    def _window_buffer(self):
        size = max(
            offset + len(bytes.fromhex(hex_))
            for _, offset, hex_ in subject.WINDOWS
        )
        buf = bytearray(size)
        for _, offset, hex_ in subject.WINDOWS:
            window = bytes.fromhex(hex_)
            buf[offset : offset + len(window)] = window
        return buf

    def test_verify_windows_requires_exact_bytes(self):
        buf = self._window_buffer()
        subject.verify_windows(bytes(buf))
        for bad in (buf, memoryview(bytes(buf))):
            with self.subTest(type=type(bad).__name__):
                with self.assertRaisesRegex(ValueError, "exact bytes"):
                    subject.verify_windows(bad)

    def test_verify_binary_requires_exact_bytes_and_digest(self):
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            subject.verify_binary(bytearray(subject.TARGET_SIZE))

        class LyingDigest(str):
            def __eq__(self, other):
                return True

            def __ne__(self, other):
                return False

            __hash__ = str.__hash__

        with self.assertRaisesRegex(ValueError, "exact string"):
            subject.verify_binary(
                bytes(subject.TARGET_SIZE), LyingDigest("0" * 64)
            )

    def test_verify_vectors_requires_exact_string(self):
        for bad in (b"length\tduplicate\n", None, 14):
            with self.subTest(vectors=bad):
                with self.assertRaisesRegex(ValueError, "exact string"):
                    subject.verify_vectors(bad)


if __name__ == "__main__":
    unittest.main()

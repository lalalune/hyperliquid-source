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


class DisplayNameDecisionExactReadTests(unittest.TestCase):
    def test_pinned_census_and_classify_controls(self):
        text = subject.VECTORS.read_text(encoding="ascii")
        self.assertEqual(subject.verify_vectors(text), 14)
        self.assertEqual(
            subject.classify(3, False, False), ("unique", "14", "418", "upsert")
        )
        self.assertEqual(
            subject.classify(101, True, True),
            ("prior_rejection", "15", "288", "none"),
        )

    def test_repeated_row_is_not_the_census(self):
        lines = subject.VECTORS.read_text(encoding="ascii").splitlines()
        repeated = "\n".join([lines[0]] + [lines[1]] * 14) + "\n"
        with self.assertRaisesRegex(ValueError, "branch-vector mismatch"):
            subject.verify_vectors(repeated)

    def test_length_spellings_are_read_exactly(self):
        text = subject.VECTORS.read_text(encoding="ascii")
        for spelling in ("+3", "0_3", " 3", "03"):
            changed = text.replace("\n3\t0\t0\tunique\t", f"\n{spelling}\t0\t0\tunique\t", 1)
            with self.assertRaisesRegex(ValueError, "branch-vector mismatch"):
                subject.verify_vectors(changed)

    def test_classify_and_image_inputs_are_exact(self):
        for args in ((True, False, False), (3.0, False, False), (-1, False, False),
                     (1 << 64, False, False), (3, 1, False), (3, False, 0)):
            with self.assertRaises(ValueError):
                subject.classify(*args)
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            subject.verify_binary(bytearray(subject.TARGET_SIZE))
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            subject.verify_windows(memoryview(b""))
        with self.assertRaisesRegex(ValueError, "exact text"):
            subject.verify_vectors(b"length\tduplicate\n")


if __name__ == "__main__":
    unittest.main()

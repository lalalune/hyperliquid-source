import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re009_db_hub_lookup115 as subject


class DbHubLookupEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if (
            not subject.TARGET.is_file()
            or subject.TARGET.stat().st_size != subject.TARGET_SIZE
        ):
            raise unittest.SkipTest("materialized node115 required")
        cls.data = subject.TARGET.read_bytes()

    def test_authenticated_target_body_windows_and_cases(self):
        metrics = subject.verify(self.data)
        self.assertEqual(metrics["body_bytes"], 841)
        self.assertEqual(metrics["selected_windows"], 3)
        self.assertEqual(metrics["cases"], 1284)

    def test_wrong_target_digest_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "wrong node115 digest"):
            subject.verify_binary(self.data, "0" * 64)

    def test_changed_body_is_rejected_after_digest_update(self):
        mutant = bytearray(self.data)
        mutant[subject.BODY_FILE_OFFSET + 0x200] ^= 1
        mutant = bytes(mutant)
        with self.assertRaisesRegex(ValueError, "wrong selected FDE body"):
            subject.verify_binary(mutant, hashlib.sha256(mutant).hexdigest())

    def test_changed_native_window_is_rejected(self):
        mutant = bytearray(self.data)
        mutant[subject.WINDOWS[1][1]] ^= 1
        with self.assertRaisesRegex(ValueError, "wrong selected window"):
            subject.verify_windows(bytes(mutant))

    def test_malformed_or_changed_cases_are_rejected(self):
        text = subject.CASES.read_text(encoding="ascii")
        lines = text.splitlines()
        lines[1] = lines[1].replace("\tmissing\t", "\tfound\t0", 1)
        with self.assertRaisesRegex(ValueError, "case mismatch"):
            subject.verify_cases("\n".join(lines) + "\n")
        with self.assertRaisesRegex(ValueError, "unknown case"):
            subject.verify_cases(
                "\n".join([lines[0], lines[1].replace("empty", "bad", 1)]) + "\n"
            )


class DbHubLookupExactReadTests(unittest.TestCase):
    # These need only the pinned case table, not the materialized
    # node115 image, so they run wherever the table is present.
    def setUp(self):
        self.text = subject.CASES.read_text(encoding="ascii")
        self.lines = self.text.splitlines()

    def test_pinned_census_is_accepted(self):
        self.assertEqual(subject.verify_cases(self.text), 1284)

    def test_repeated_valid_row_is_not_the_census(self):
        # One individually valid row repeated to the pinned count
        # used to pass: rows were checked in isolation, never as
        # the exact census (a whole case could be dropped).
        repeated = [self.lines[0]] + [self.lines[1]] * 1284
        with self.assertRaisesRegex(ValueError, "case mismatch"):
            subject.verify_cases("\n".join(repeated) + "\n")

    def test_height_and_query_spellings_are_read_exactly(self):
        # The height was never compared with the case, and int()
        # spellings aliased the pinned query.
        for mutant in (
            self.text.replace(
                "height_zero_hit\t0\t7\t", "height_zero_hit\t1\t7\t", 1
            ),
            self.text.replace(
                "height_zero_hit\t0\t7\t", "height_zero_hit\ta\t7\t", 1
            ),
            self.text.replace(
                "height_zero_hit\t0\t7\t", "height_zero_hit\t0\t+7\t", 1
            ),
            self.text.replace(
                "height_zero_hit\t0\t7\t", "height_zero_hit\t0\t0_7\t", 1
            ),
        ):
            with self.subTest(mutant=mutant[-60:]):
                with self.assertRaisesRegex(ValueError, "case mismatch"):
                    subject.verify_cases(mutant)

    def test_image_cases_and_scan_inputs_are_read_exactly(self):
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            subject.verify_windows(bytearray(1024))
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            subject.verify_binary(memoryview(b""))
        with self.assertRaisesRegex(ValueError, "exact text"):
            subject.verify_cases(self.text.encode("ascii"))
        with self.assertRaisesRegex(ValueError, "exact ints"):
            subject._scan([7, 9], True)
        with self.assertRaisesRegex(ValueError, "exact ints"):
            subject._scan([True], 1)
        self.assertEqual(subject._scan([7, 9], 7), ("found", "0"))
        self.assertEqual(subject._scan([7, 9], 8), ("missing", ""))


if __name__ == "__main__":
    unittest.main()

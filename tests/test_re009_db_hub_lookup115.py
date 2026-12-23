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


class CaseTableIntegrityTests(unittest.TestCase):
    """verify_cases alone, without the materialized binary."""

    def _text(self):
        return subject.CASES.read_text(encoding="ascii").splitlines()

    def test_frozen_queries_in_any_order(self):
        header, *rows = self._text()
        self.assertEqual(subject.verify_cases("\n".join([header, *reversed(rows)])), 1284)

    def test_matching_results_cannot_replace_distinct_inputs(self):
        text = subject.CASES.read_text(encoding="ascii")
        for case, height, query, replacement, error in [
            ("empty", 1, 255, "00", "duplicate case row"),
            ("empty", 1, 255, "511", "expected byte query"),
            ("height_zero_hit", 0, 7, "263", "wrong probe query"),
            ("height_zero_miss", 0, 8, "10", "wrong probe query"),
            ("high_bits_low_zero", 1, 256, "0", "wrong probe query"),
            ("high_bits_low_ff", 1, 511, "255", "wrong probe query"),
        ]:
            with self.subTest(case=case, replacement=replacement):
                prefix = f"{case}\t{height}\t"
                mutant = text.replace(f"{prefix}{query}\t", f"{prefix}{replacement}\t")
                self.assertNotEqual(text, mutant)
                with self.assertRaisesRegex(ValueError, error):
                    subject.verify_cases(mutant)

    def test_one_family_cannot_stand_in_for_all_five(self):
        rows = [self._text()[0]]
        rows.extend(f"empty\t1\t{q}\tmissing\t" for q in range(subject.EXPECTED_CASES))
        with self.assertRaisesRegex(ValueError, "expected byte query"):
            subject.verify_cases("\n".join(rows))

    def test_duplicate_row_cannot_replace_a_distinct_case(self):
        rows = self._text()
        self.assertEqual(
            subject.verify_cases("\n".join(rows) + "\n"),
            subject.EXPECTED_CASES)
        rows[-1] = rows[1]
        with self.assertRaisesRegex(ValueError, "duplicate case row"):
            subject.verify_cases("\n".join(rows) + "\n")

    def test_height_and_extra_column_are_checked(self):
        rows = self._text()
        rows[1] = rows[1].replace("\t1\t", "\t0\t", 1)
        with self.assertRaisesRegex(ValueError, "wrong height"):
            subject.verify_cases("\n".join(rows) + "\n")
        rows = self._text()
        rows[1] += "\tEXTRA"
        with self.assertRaisesRegex(ValueError, "malformed case row"):
            subject.verify_cases("\n".join(rows) + "\n")


class ExactSpellingTests(unittest.TestCase):
    """Non-exact spellings refuse before size/digest/case checks."""

    def test_verify_binary_requires_exact_bytes_and_str(self):
        class BytesSubclass(bytes):
            pass

        class StrSubclass(str):
            pass

        for data in (bytearray(b"x"), memoryview(b"x"), BytesSubclass(b"x"),
                     "x", None, [120]):
            with self.subTest(data=type(data).__name__):
                with self.assertRaisesRegex(ValueError, "exact bytes"):
                    subject.verify_binary(data)
        for digest in (StrSubclass("0" * 64), b"0" * 64, None):
            with self.subTest(digest=type(digest).__name__):
                with self.assertRaisesRegex(ValueError, "exact str"):
                    subject.verify_binary(b"x", digest)

    def test_verify_windows_and_cases_require_exact_types(self):
        class StrSubclass(str):
            pass

        for data in (bytearray(b"x"), memoryview(b"x"), "x", None):
            with self.subTest(data=type(data).__name__):
                with self.assertRaisesRegex(ValueError, "exact bytes"):
                    subject.verify_windows(data)
        for text in (StrSubclass("case"), b"case", None, ["case"]):
            with self.subTest(text=type(text).__name__):
                with self.assertRaisesRegex(ValueError, "exact str"):
                    subject.verify_cases(text)

    def test_verify_requires_exact_or_none(self):
        for kwargs in ({"data": bytearray(b"x")}, {"data": "x"},
                       {"cases": b"case"}, {"cases": 1}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaisesRegex(ValueError, "exact bytes/None"):
                    subject.verify(**kwargs)



class Surrogate0015Test(unittest.TestCase):
    def test_refuses_surrogate_text_0015(self):
        # An exact str holding a lone surrogate passed the type
        # gate, so the refusal carried text that cannot be
        # written as UTF-8 instead of refusing the text itself.
        import re009_db_hub_lookup115 as _mod0015
        header = "case\theight\tquery\tresult\tvalue_index\n"
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            _mod0015.verify_cases(header + "\ud800\t1\t0\tx\t0\n")
        with self.assertRaisesRegex(ValueError, "wrong case count"):
            _mod0015.verify_cases(header)
if __name__ == "__main__":
    unittest.main()

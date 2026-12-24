import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc
import unwind_registry as ur


class TestUnwindRegistry115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = uc.load_target()

    def test_import_and_summary(self):
        summary = ur.summarize_registry_unwind(self.target, ROOT)
        self.assertEqual(summary["all_fdes"], 135313)
        self.assertEqual(summary["all_lsdas"], 52682)
        self.assertGreaterEqual(summary["compared_with_unwind_result"], 111000)
        self.assertGreaterEqual(summary["by_verdict"]["equal"], 110680)
        # All 7 settled callsite windows + 7 native7 windows must be imported as equal
        merged = ur.import_ledgers(self.target, ROOT)
        for va in (0x1419300, 0x161dcf0, 0x606d9f0, 0x606dd10, 0x61c4080, 0x63f09d0, 0x63f09f0,
                   0x3bfa110, 0x3f0e920, 0x3f0eb10, 0x564a410, 0x232be90, 0x232c5f0, 0x232d270):
            self.assertEqual(merged[va]["result"], "equal", f"{va:#x} must be equal")

    def test_sweep_cfa_and_table_verdict_is_imported(self):
        # RE-002-i11364-unwind-sweep-w1 has one window whose program and table both differ.
        merged = ur.import_ledgers(self.target, ROOT)
        rec = merged[0x447F950]
        self.assertEqual(rec["result"], "cfa-and-table")
        node = ur.frame_digest(self.target.frame(0x447F950))
        self.assertNotEqual(rec["record"], node)
        with self.assertRaises(ValueError):
            ur.validate_unwind_record({**rec, "record": node}, 0x447F950, self.target)

    def test_negative_controls(self):
        va = 0x1419300
        fr = self.target.frame(va)
        good_digest = ur.frame_digest(fr)
        fde_b, lsda_b = ur.frame_sizes(fr)
        base = {"result": "equal", "record": good_digest, "fde_bytes": fde_b,
                "lsda_bytes": lsda_b, "evidence": ur.NATIVE7_RESULTS}
        self.assertTrue(ur.validate_unwind_record(base, va, self.target))

        # 1. Wrong verdict enum
        with self.assertRaises(ValueError):
            ur.validate_unwind_record({**base, "result": "bogus"}, va, self.target)
        # 2. Equal claimed with corrupted digest
        bad_dig = ("0" if good_digest[0] != "0" else "1") + good_digest[1:]
        with self.assertRaises(ValueError):
            ur.validate_unwind_record({**base, "record": bad_dig}, va, self.target)
        # 3. Non-equal claimed with exact matching digest
        with self.assertRaises(ValueError):
            ur.validate_unwind_record({**base, "result": "padding"}, va, self.target)
        # 4. Wrong FDE byte size
        with self.assertRaises(ValueError):
            ur.validate_unwind_record({**base, "fde_bytes": fde_b + 4}, va, self.target)
        # 5. Wrong LSDA byte size
        with self.assertRaises(ValueError):
            ur.validate_unwind_record({**base, "lsda_bytes": lsda_b + 1}, va, self.target)
        # 6. Unknown extra field
        with self.assertRaises(ValueError):
            ur.validate_unwind_record({**base, "unexpected": True}, va, self.target)
        # 7. Non-FDE VA rejected
        with self.assertRaises(ValueError):
            ur.validate_unwind_record(base, va + 1, self.target)
        # 8. Digest with a trailing newline is not a 16-hex digest: the
        # $-anchored match used to accept it, so a non-equal verdict
        # carrying one validated as strict.
        with self.assertRaises(ValueError):
            ur.validate_unwind_record(
                {**base, "result": "padding", "record": bad_dig + "\n"},
                va, self.target)
        with self.assertRaises(ValueError):
            ur.validate_unwind_record(
                {**base, "record": good_digest + "\n"}, va, self.target)


if __name__ == "__main__":
    unittest.main()

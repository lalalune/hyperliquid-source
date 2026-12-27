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
        self.assertGreaterEqual(summary["compared_with_unwind_result"], 125000)
        self.assertGreaterEqual(summary["by_verdict"]["equal"], 125000)
        # All 7 settled callsite windows + 7 native7 windows must be imported as equal
        merged = ur.import_ledgers(self.target, ROOT)
        for va in (0x1419300, 0x161dcf0, 0x606d9f0, 0x606dd10, 0x61c4080, 0x63f09d0, 0x63f09f0,
                   0x3bfa110, 0x3f0e920, 0x3f0eb10, 0x564a410, 0x232be90, 0x232c5f0, 0x232d270,
                   0x18de720, 0x3f303b0, 0x5a4e770, 0x1826cd0, 0x2fab5b0, 0x47fea80):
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

    def test_compiled_record_ledgers_are_imported(self):
        # The digest comes from the stored FDE, CIE and table, so the row's own claim of equality is not what is imported.
        import json

        merged = ur.import_ledgers(self.target, ROOT)
        for rel in ur.COMPILED_RECORD_LEDGERS:
            rows = [json.loads(line) for line in (ROOT / rel).read_text().splitlines()]
            self.assertGreater(len(rows), 0, rel)
            with_table = 0
            for row in rows:
                made = ur.compiled_frame(row)
                same = ur.frame_digest(made) == ur.frame_digest(self.target.frame(row["start"]))
                self.assertEqual(same, row.get("result", "equal") == "equal", hex(row["start"]))
                if same:
                    self.assertEqual(merged[row["start"]]["result"], "equal", hex(row["start"]))
                with_table += made["lsda"] is not None
                fde = bytearray.fromhex(row["fde"])
                fde[12] ^= 1  # The function size.
                self.assertNotEqual(ur.frame_digest(ur.compiled_frame({**row, "fde": fde.hex()})), ur.frame_digest(made))
                if row["lsda"] is not None:
                    table = bytearray.fromhex(row["lsda"])
                    table[-1] ^= 1
                    try:
                        changed = ur.frame_digest(ur.compiled_frame({**row, "lsda": table.hex()}))
                    except ValueError:
                        continue  # Refused: the changed table does not parse.
                    self.assertNotEqual(changed, ur.frame_digest(made))
            self.assertGreater(with_table, 0, rel)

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


    def test_exclude_respellings_still_exclude_the_sweep(self):
        # exclude names the file, not one spelling of it: a sweep
        # computing its own prior excludes its results.tsv by a
        # ./, ../, absolute or symlinked spelling and must still
        # be left out, or it imports its own verdicts as evidence.
        import tempfile

        frame = {"range": (0, 16), "cfa": b"\x00\x00", "cie": None,
                 "personality": None, "lsda": None, "types": ()}

        class FakeTarget:
            fdes = {0x1000: object()}

            def frame(self, va):
                return frame

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sweep_dir = (root / "research/work-items"
                         / "RE-002-i11364-unwind-sweep-w9")
            sweep_dir.mkdir(parents=True)
            results = sweep_dir / "results.tsv"
            results.write_text(
                "start\tresult\trecord\n1000\tpadding\t"
                + "0" * 16 + "\n")
            rel = ("research/work-items/"
                   "RE-002-i11364-unwind-sweep-w9/results.tsv")
            # Control: unexcluded, the sweep row is imported.
            self.assertIn(0x1000, ur.import_ledgers(FakeTarget(), root))
            (root / "link").symlink_to(sweep_dir)
            for spelling in (
                    rel,
                    "./" + rel,
                    "research/work-items/../work-items/"
                    "RE-002-i11364-unwind-sweep-w9/results.tsv",
                    str(results),
                    "link/results.tsv"):
                with self.subTest(spelling=spelling):
                    self.assertEqual(
                        ur.import_ledgers(FakeTarget(), root,
                                          exclude=[spelling]),
                        {})


    def test_curated_ledger_row_without_an_fde_is_refused_by_name(self):
        # The bulk/build-variants/callsite/compiled ledgers name exact
        # #115 windows: a row whose start has no FDE must meet the
        # named refusal validate_unwind_record already gives, not a
        # bare KeyError from target.frame() while sizing the record.
        import tempfile

        frame = {"range": (0, 16), "cfa": b"\x00\x00", "cie": None,
                 "personality": None, "lsda": None, "types": ()}

        class FakeTarget:
            fdes = {0x1000: object()}

            def frame(self, va):
                if va not in self.fdes:
                    raise KeyError(va)
                return frame

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bulk = root / ur.BULK_RESULTS
            bulk.parent.mkdir(parents=True)
            bulk.write_text("start\tresult\trecord\n1000\tpadding\t"
                            + "0" * 16 + "\n")
            self.assertIn(0x1000, ur.import_ledgers(FakeTarget(), root))
            bulk.write_text("start\tresult\trecord\n2000\tpadding\t"
                            + "0" * 16 + "\n")
            with self.assertRaisesRegex(ValueError, "has no FDE in node #115"):
                ur.import_ledgers(FakeTarget(), root)


if __name__ == "__main__":
    unittest.main()

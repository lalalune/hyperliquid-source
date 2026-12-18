"""Node 115 object-census controls for #11364. No compiler or target execution."""
import copy
import csv
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import object_census as census


class ObjectBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (census.HERE / "directions.tsv").open() as stream:
            cls.rows = list(csv.DictReader(stream, delimiter="\t"))
        cls.data = census.census_data()
        cls.index = next(i for i, r in enumerate(cls.data["rows"]) if not r["last_fde"])
        cls.prior_index = next(i for i, r in enumerate(cls.data["rows"]) if r["start"] == "15472b0")

    def authenticated_row(self):
        data = copy.deepcopy(self.data)
        row = data["rows"][self.index]
        row["object"] = census.OBJECT_PREFIX + "/fixture.o"
        row["object_sha256"] = hashlib.sha256(b"expected fixture bytes").hexdigest()
        return data

    def test_archive(self):
        self.assertEqual(len(census.check_census(self.rows, self.data)), 55)
        summary = census.summary(self.rows, {})
        self.assertEqual(summary["object_authenticated_rows"], 0)
        self.assertEqual(summary["unretained_observation_rows"], 55)

    def test_reject_foreign_record_or_invalid_position(self):
        row = self.data["rows"][self.index]
        for field, value, reason in (
            ("key", [row["key"][0] + 1, *row["key"][1:]], "selected symbol and record"),
            ("rebuild_cfa_bytes", row["rebuild_cfa_bytes"] + 8, "padding length"),
            ("fde_position", 0, "FDE index"),
            ("fde_position", row["object_fdes"] + 1, "FDE index"),
            ("node_fde_va_mod8", row["node_fde_va_mod8"] ^ 1, "node residue"),
            ("rebuild_fde_section_offset", row["rebuild_fde_section_offset"] + 1, "unaligned"),
        ):
            with self.subTest(field=field, value=value):
                bad = copy.deepcopy(self.data)
                bad["rows"][self.index][field] = value
                with self.assertRaisesRegex(ValueError, reason):
                    census.check_census(self.rows, bad)

    def test_reject_object_marker_and_path_corruption(self):
        for field, value, reason in (
            ("object", None, "object path"),
            ("object", "/tmp/unretained.o", "object path"),
            ("object", "work/../outside.o", "object path"),
            ("object", census.OBJECT_PREFIX + "/unhashed.o", "unretained object path"),
            ("object_sha256", "Z" * 64, "object hash format"),
            ("object_sha256", 0, "object hash format"),
        ):
            with self.subTest(field=field, value=value):
                bad = copy.deepcopy(self.data)
                bad["rows"][self.index][field] = value
                with self.assertRaisesRegex(ValueError, reason):
                    census.check_census(self.rows, bad)
        bad = copy.deepcopy(self.data)
        del bad["rows"][self.index]["object_sha256"]
        with self.assertRaisesRegex(ValueError, "object authentication marker"):
            census.check_census(self.rows, bad)

    def test_unretained_missing_path_is_only_an_observation(self):
        bad = copy.deepcopy(self.data)
        bad["rows"][self.index]["object"] = "work/not-retained/definitely-absent.o"
        bad["rows"][self.index]["object_sha256"] = None
        self.assertEqual(len(census.check_census(self.rows, bad)), 55)

    def test_retained_object_authentication_controls(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.o"
            bad = self.authenticated_row()
            with patch.object(census, "OBJECTS", Path(folder)):
                with self.assertRaisesRegex(ValueError, "retained object missing"):
                    census.check_census(self.rows, bad)
                path.write_bytes(b"expected fixture bytes")
                self.assertEqual(len(census.check_census(self.rows, bad)), 55)
                path.write_bytes(b"wrong fixture bytes")
                with self.assertRaisesRegex(ValueError, "object hash mismatch"):
                    census.check_census(self.rows, bad)
                path.write_bytes(b"expected fixture bytes")
                bad["rows"][self.index]["object_sha256"] = "0" * 64
                with self.assertRaisesRegex(ValueError, "object hash mismatch"):
                    census.check_census(self.rows, bad)

    def test_reject_moved_prior_fresh_row(self):
        bad = copy.deepcopy(self.data)
        row = bad["rows"].pop(self.prior_index)
        bad["missing"].append({"harness": row["harness"], "starts": [row["start"]]})
        with self.assertRaisesRegex(ValueError, "prior fresh row missing"):
            census.check_census(self.rows, bad)

    def test_reject_changed_prior_fresh_position(self):
        bad = copy.deepcopy(self.data)
        bad["rows"][self.prior_index]["rebuild_fde_section_offset"] += 8
        with self.assertRaisesRegex(ValueError, "prior fresh row field rebuild_fde_section_offset"):
            census.check_census(self.rows, bad)

    def test_prior_count_is_checked_and_summary_is_derived(self):
        prior = copy.deepcopy(census.prior_data())
        prior["rows"].pop()
        with patch.object(census, "prior_data", return_value=prior):
            with self.assertRaisesRegex(ValueError, "prior rebuild count"):
                census.check_prior(self.rows, self.data)
            self.assertEqual(census.summary(self.rows, {})["prior_reproduced_rows"], 4)

    def test_reject_lost_prior_missing_observation(self):
        bad = copy.deepcopy(self.data)
        missing = next(row for row in bad["missing"] if "47510a0" in row["starts"])
        missing["starts"].remove("47510a0")
        with self.assertRaisesRegex(ValueError, "prior missing candidate is not a fresh miss"):
            census.check_prior(self.rows, bad)

    def test_reject_unauthenticated_prior_object_claim(self):
        prior = copy.deepcopy(census.prior_data())
        prior["rows"][0]["object"] = census.OBJECT_PREFIX + "/prior-fixture.o"
        prior["rows"][0]["object_sha256"] = "0" * 64
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(census, "prior_data", return_value=prior), \
                    patch.object(census, "OBJECTS", Path(folder)):
                with self.assertRaisesRegex(ValueError, "retained object missing"):
                    census.check_prior(self.rows, self.data)

    def test_reject_wrong_build_membership(self):
        bad = copy.deepcopy(self.data)
        bad["builds"][0]["harnesses"] = [-1]
        with patch.object(census, "census_data", return_value=bad):
            with self.assertRaisesRegex(ValueError, "build harness IDs"):
                census.check(self.rows, {})


if __name__ == "__main__":
    unittest.main()

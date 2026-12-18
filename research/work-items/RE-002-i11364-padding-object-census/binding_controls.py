"""Node 115 object-census controls for #11364. No compiler or target execution."""
import copy
import csv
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

    def test_archive(self):
        self.assertEqual(len(census.check_census(self.rows, self.data)), 55)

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

    def test_reject_wrong_build_membership(self):
        bad = copy.deepcopy(self.data)
        bad["builds"][0]["harnesses"] = [-1]
        with patch.object(census, "census_data", return_value=bad):
            with self.assertRaisesRegex(ValueError, "build harness IDs"):
                census.check(self.rows, {})


if __name__ == "__main__":
    unittest.main()

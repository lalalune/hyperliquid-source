"""Static controls for the single node #115 drop-glue sibling replacement (issue #11390)."""
import copy
import json
from pathlib import Path
import runpy
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-002-node115-i11390-drop-sibling"
PACKET = ROOT / REL
WINDOW_ID = "node115-i3929-hse2-36cfb00"


class DropSibling(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        # census.py reads the live registry row; a dependency relocation fill
        # (RE-002-i11390-rust-*-relocations-waveN) later replaced it and kept it
        # whole as prior_candidate. Check the row this packet compared against.
        filled = cls.m["owners"]

        def owners():
            live, _ = filled()
            live = unfilled(live, DEPENDENCY_WAVES)
            return live, live["prior_candidate"]
        cls.m["verify"].__globals__["owners"] = cls.m["owners"] = owners
        cls.doc = json.loads((PACKET / "census.json").read_bytes())

    def test_record_and_static_comparison(self):
        self.assertEqual(self.doc["target_sha256"], self.m["NODE"])
        self.assertEqual(len(self.doc["records"]), 1)
        row = self.doc["records"][0]
        self.assertEqual(row["id"], WINDOW_ID)
        self.assertEqual((row["start"], row["end"]), (0x36CFB00, 0x36CFB80))
        self.assertEqual(row["sibling_start"], 0x3D842A0)
        self.assertEqual((row["function"], row["dependency"]), ("core::ptr::drop_in_place", "rust-core"))
        self.assertEqual(row["source_offset"], 42276)
        self.assertEqual(row["source_body_sha256"], "b35c14a39415f47a3522661e7aaf1bd1dcb122a88653c78aea8e24d6695b0554")
        self.assertEqual(row["target_body_sha256"], "99f51945e781bf0d4d8f00c12964daea43e631508daaf0079ab3164ab47e6c96")
        self.assertEqual(row["replaced_source_body_sha256"], "9544e503a34fa32e44daeb6969cadd659dc88afe032bc509e8edbec53fd7e698")
        self.assertEqual(row["relocations"], [
            {"offset": 32, "width": 4, "kind": 9, "addend": -4},
            {"offset": 114, "width": 4, "kind": 9, "addend": -4},
        ])
        self.assertEqual(self.m["verify"](self.doc), {
            "windows": 1,
            "bytes": 128,
            "raw_equal_bytes": 120,
            "distinct_bodies": 1,
            "relocations": 2,
            "equal_destinations": 2,
            "replaced_differences": 6,
            "rust-core": 1,
        })

    def test_replacement_row_and_old_candidate_difference(self):
        live, old = self.m["owners"]()
        self.assertEqual(live["id"], "node115-dgs-36cfb00")
        self.assertEqual(old["id"], WINDOW_ID)
        self.assertEqual(live["source"]["body_sha256"],
                         self.doc["records"][0]["source_body_sha256"])
        self.assertEqual(self.m["relocations"](live), self.doc["records"][0]["relocations"])
        self.assertEqual(old["source"]["body_sha256"], "9544e503a34fa32e44daeb6969cadd659dc88afe032bc509e8edbec53fd7e698")
        data, shift, _, _ = self.m["node"]()
        source = self.m["body"](old["source"], 128)
        target = data[0x36CFB00 + shift:0x36CFB80 + shift]
        result = self.m["compare"](source, target, self.m["relocations"](old))
        self.assertFalse(result["relocation_qualified"])
        self.assertEqual(result["non_relocation_bytes"], 120)
        self.assertEqual(result["raw_equal_bytes"], 114)
        self.assertEqual(result["non_relocation_difference_offsets"], [28, 50, 51, 74, 78, 97])

    def test_changed_records_are_rejected(self):
        def moved(row):
            row["relocations"][0]["offset"] += 1

        edits = (
            moved,
            lambda row: row["relocations"].pop(),
            lambda row: row.update(end=row["end"] - 1),
            lambda row: row.update(equal_destinations=row["equal_destinations"] + 1),
            lambda row: row.update(source_offset=row["source_offset"] + 1),
            lambda row: row.update(raw_equal_bytes=row["raw_equal_bytes"] + 1),
        )
        for edit in edits:
            with self.subTest(edit=edit):
                doc = copy.deepcopy(self.doc)
                edit(doc["records"][0])
                with self.assertRaises(ValueError):
                    self.m["verify"](doc)


if __name__ == "__main__":
    unittest.main()

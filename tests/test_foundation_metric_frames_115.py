"""Node #115 Foundation metric framing and append control."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-metrics"
probe = runpy.run_path(str(HERE/"replay.py"))
STATS, SAMPLE, DELTA = probe["WRITERS"]
WRITE, PANIC = probe["WRITE"], probe["PANIC"]


def flip(row, field, index):
    data = bytearray.fromhex(row[field])
    data[index] ^= 1
    row[field] = data.hex()


class MetricFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((HERE/"records.json").read_bytes())

    def setUp(self):
        self.doc = deepcopy(self.saved)
        self.rows = {row["start"]: row for row in self.doc["rows"]}

    def compare(self):
        return probe["compare"](self.doc, self.image)

    def test_exact_and_control(self):
        summary, ledger = self.compare()
        self.assertEqual(ledger, (HERE/"results.tsv").read_text())
        self.assertEqual(json.loads(json.dumps(summary)), json.loads((HERE/"placements.json").read_bytes()))
        self.assertEqual(sum(row["frame"]["range"] for row in self.rows.values()), 2000)
        self.assertEqual(len(summary["different_lengths"]), 12)
        for start, row in self.rows.items():
            digest = sha256(self.image.body(start, len(bytes.fromhex(row["body"])))).hexdigest()
            self.assertEqual(digest, summary["placed"][hex(start)]["sha256"])
        self.assertEqual(self.rows[STATS]["body"], self.rows[DELTA]["body"])
        self.assertNotEqual(self.rows[SAMPLE]["body"], self.rows[STATS]["body"])
        self.assertEqual(self.doc["control"]["frame"]["range"], 387)

    def test_wrong_digest(self):
        self.doc["target_sha256"] = "0"*64
        with self.assertRaisesRegex(ValueError, "target digest"):
            self.compare()

    def test_identical_unplaced_code_does_not_allow_serializer_swap(self):
        self.rows[STATS]["names"][1] = self.rows[DELTA]["names"][1]
        with self.assertRaisesRegex(ValueError, "direct target"):
            self.compare()

    def test_record_indirection(self):
        self.rows[SAMPLE]["body"] = self.rows[STATS]["body"]
        with self.assertRaisesRegex(ValueError, "code differs"):
            self.compare()

    def test_newline(self):
        flip(self.rows[STATS], "body", 0xed)
        with self.assertRaisesRegex(ValueError, "code differs"):
            self.compare()

    def test_local_append_reference(self):
        flip(self.rows[DELTA], "linked_body", 254)
        with self.assertRaisesRegex(ValueError, "local references"):
            self.compare()

    def test_cannot_reassign_shared_append(self):
        self.rows[DELTA]["names"][6] = self.rows[DELTA]["names"][4]
        with self.assertRaisesRegex(ValueError, "shared local callee"):
            self.compare()

    def test_cold_write_and_gate_are_distinct(self):
        self.rows[WRITE]["names"][2] = self.rows[WRITE]["names"][6]
        with self.assertRaisesRegex(ValueError, "GOT target"):
            self.compare()

    def test_helper_gap_cannot_be_silently_removed(self):
        self.rows[WRITE]["linked_sizes"][2] = 416
        with self.assertRaisesRegex(ValueError, "callee extent gaps"):
            self.compare()

    def test_false_panic_location_match(self):
        self.rows[PANIC]["location"] = ["base/src/liner.rs", 75, 29]
        with self.assertRaisesRegex(ValueError, "compiler panic location"):
            self.compare()

    def test_corrupt_cfa_even_with_updated_digest(self):
        row = self.rows[SAMPLE]
        flip(row["frame"], "cfa", -1)
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        with self.assertRaisesRegex(ValueError, "frame differs"):
            self.compare()

    def test_inline_control(self):
        self.doc["control"]["names"][2] = self.rows[WRITE]["names"][2]
        with self.assertRaisesRegex(ValueError, "control inlining"):
            self.compare()


if __name__ == "__main__":
    unittest.main()

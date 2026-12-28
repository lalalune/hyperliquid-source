"""Full-function evidence and negative controls for node #115 file trackers."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-trackers"
probe = runpy.run_path(str(PACKET/"replay.py"))


class TrackerFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.doc = json.loads((PACKET/"records.json").read_bytes())

    def setUp(self):
        self.capture = deepcopy(self.doc)
        self.rows = {row["start"]: row for row in self.capture["rows"]}

    def rejects(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            probe["compare"](self.capture, self.image)

    def test_offline_replay(self):
        summary, results = probe["compare"](self.capture, self.image)
        self.assertEqual(summary, json.loads((PACKET/"placements.json").read_bytes()))
        self.assertEqual(results, (PACKET/"results.tsv").read_text())
        self.assertEqual(sum(len(p["fields"]) for p in summary["placed"].values()), 458)
        self.assertEqual(sum(probe["SIZES"].values()), 17912)

    def test_other_node(self):
        self.capture["target_sha256"] = "f"*64
        self.rejects("target digest")

    def test_missing_loader(self):
        self.capture["rows"].pop()
        self.rejects("unordered start")

    def test_wrong_rule_reader(self):
        row = self.rows[probe["RULE"]]
        ack = self.rows[probe["ACK"]]
        self.assertEqual(row["body"], ack["body"])
        index = row["relocations"].index([470, 4])
        row["names"][index] = ack["names"][index]
        self.rejects("internal call target")

    def test_wrong_name_behind_promoted_pointer(self):
        self.rows[probe["ACK"]]["literals"]["90"] = b"crit_msg_ignore".hex()
        self.rejects("compiler literal")

    def test_different_reload_field(self):
        row = self.rows[0x1549950]
        row["addends"][row["addends"].index(20)] = -4
        self.rejects("ELF addend")

    def test_matcher_binding(self):
        row = self.rows[0x1507F10]
        row["names"][row["names"].index("bcmp")] = "memcmp"
        self.rejects("GOT role")

    def test_changed_opcode(self):
        row = self.rows[0x1503D50]
        row["body"] = "90" + row["body"][2:]
        self.rejects("code differs")

    def test_rehashed_bad_cfa(self):
        row = self.rows[0x1503330]
        row["frame"]["cfa"] += "01"
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        self.rejects("frame differs")

    def test_lost_control_spill(self):
        row = self.capture["controls"][0]
        row["body"] = row["body"][:34] + "90" + row["body"][36:]
        self.rejects("caller spill")


if __name__ == "__main__":
    unittest.main()

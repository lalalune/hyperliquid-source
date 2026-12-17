"""Unwind records and exception tables of 25 node #115 container codecs. Nothing captured executes."""
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKET = ROOT / "research/work-items/RE-005-node115-bincode-fork-container-unwind-records"
# Exception tables of the builds that first matched the code bytes of these windows.
FIRST_BUILD = {
    "0x232be90": "ffff0111ec026d850500e6040d830500f3043c0000000000",
    "0x232c140": "ffff011da8020be80400db0209c90400e402c8010000ac040de60400b904420000000000",
    "0x232c3c0": "ffff0111a8023a860400e7030d840400f403370000000000",
    "0x232c5f0": "ffff0111ec026d850500e6040d830500f3043c0000000000",
    "0x232c8a0": "ffff0111ee02798f0500f0040d8d0500fd04380000000000",
    "0x232cb60": "ffff0111a8023cfe0300df030dfc0300ec03370000000000",
    "0x232cd90": "ffff0111a40239990400fa030d97040087043b0000000000",
    "0x232cfe0": "ffff0111ce025ed80400b9040dd60400c6043c0000000000",
    "0x232d270": "ffff0111ec026d850500e6040d830500f3043c0000000000",
    "0x232d520": "ffff0111a8023cfe0300df030dfc0300ec03370000000000",
    "0x58253f0": "ffff0111a1030bd30400b6040dd50400c3043c0000000000",
}


class ContainerUnwindRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "verify.py"))
        cls.rows = json.loads((PACKET / "records.json").read_bytes())["windows"]
        cls.records = cls.v["Records"]()

    def test_every_record_is_equal(self):
        self.assertEqual((25, 14257), (len(self.rows), sum(r["size"] for r in self.rows)))
        for row in self.rows:
            self.assertEqual({True}, set(self.records.compare(row).values()), row["start"])

    def test_wrong_records_are_rejected(self):
        self.assertEqual(dict(other_program=350, other_lsda=400, flipped_program=1434, flipped_lsda=684, longer_range=25),
                         self.records.controls(self.rows))

    def test_tables_of_the_first_builds_are_rejected(self):
        rows = {r["start"]: r for r in self.rows}
        self.assertEqual(11, len(FIRST_BUILD))
        for start, lsda in FIRST_BUILD.items():
            self.assertFalse(self.records.compare(dict(rows[start], lsda=lsda))["lsda"], start)

    def test_leading_row_separates_the_two_groups(self):
        """The u64 decoder call lies in an explicit row without landing pad only where its unit was separate."""
        for row in self.rows:
            start, length, pad, action = self.v["call_sites"](row["lsda"])[0]
            if row["build"] == "int":
                self.assertEqual((0, 0, 0), (start, pad, action), row["start"])
            if row["build"] == "element":
                self.assertNotEqual(0, start, row["start"])

    def test_padding_rule_needs_the_last_fde(self):
        row = next(r for r in self.rows if r["last_in_object"] and r["program"].endswith("00000000"))
        self.assertFalse(self.records.compare(dict(row, last_in_object=False))["program"])

    def test_windows_are_registered_once(self):
        spans = [(w["start"], w["end"]) for w in byte_progress.load_registry(ROOT)["windows"] if w["target"] == "node115"]
        for row in self.rows:
            start = int(row["start"], 16)
            self.assertEqual(1, spans.count((start, start + row["size"])), row["start"])


if __name__ == "__main__":
    unittest.main()

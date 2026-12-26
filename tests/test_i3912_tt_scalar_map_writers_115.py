"""Recorded comparison for node 115's three writers of the VoteGlobalAction TT scalar map."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3912-tt-scalar-map-writers-115"
SHARD = ROOT / "research/byte-windows/re-010-i3912-tt-scalar-map-writers-115.json"
TARGETS = [(0x2541380, 0x2541923), (0x461D2A0, 0x461D843), (0x5028680, 0x5028C23)]


class TtScalarMapWritersTest(unittest.TestCase):
    def test_recorded_bodies_callees_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('"by_literals": 3, "functions": 3, "bytes": 4329', run.stdout)
        for start, _ in TARGETS:
            self.assertIn(f"{start:#x} 1443 bytes, 32 fields, 11 called symbols, 1 identified by a body", run.stdout)
        self.assertIn("controls rejected: 9 of 9", run.stdout)

    def test_registered_windows_are_the_three_functions(self):
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], TARGETS)
        records = json.loads((PACKET / "records.json").read_text())["records"]
        for index, (window, record) in enumerate(zip(windows, records)):
            self.assertEqual(window["source"]["body_sha256"], record["source_body_sha256"])
            self.assertEqual(window["relocations"]["pointer"], ["records", index, "relocations"])

    def test_each_copy_calls_its_own_value_serializer(self):
        callees = json.loads((PACKET / "records.json").read_text())["callees"]
        value = {start: [(row["node"], row["basis"]) for row in rows if "vote_global" in row["symbol"]]
                 for start, rows in callees.items()}
        self.assertEqual(value, {"0x2541380": [("0x28e1150", "equal body")],
                                 "0x461d2a0": [("0x46b3250", "record of RE-010-alt-action-serializers")],
                                 "0x5028680": [("0x53aa0e0", "equal body")]})
        for rows in callees.values():
            self.assertEqual(len(rows), 11)
            self.assertEqual(len({row["symbol"] for row in rows}), 11)
            self.assertEqual(sum(row["basis"] == "address only" for row in rows), 10)

    def test_edits_are_packet_files(self):
        self.assertIn("rows.next().map(|(k, v)| (k, v))", (PACKET / "map_iter.rs").read_text())
        self.assertIn("pub enum ReferenceOracleScalar", (PACKET / "scalar.rs").read_text())


if __name__ == "__main__":
    unittest.main()

"""Recorded comparison for node 115's owned-Vec MessagePack writer of the reference-oracle configs record."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3916-reference-oracle-configs-rmp-4d72ee0-115"
SHARD = ROOT / "research/byte-windows/re-007-i3916-reference-oracle-configs-rmp-4d72ee0-115.json"


class ReferenceOracleConfigsOwnedVecTest(unittest.TestCase):
    def test_recorded_body_replays(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("0x4d72ee0..0x4d73516 1590 B: 1502 raw equal, 112 relocation, 1478 single-byte changes rejected",
                      run.stdout)
        self.assertIn("PASS 1 windows, 1590 B", run.stdout)

    def test_registered_window_is_the_record(self):
        (window,) = json.loads(SHARD.read_text())["windows"]
        (record,) = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual((window["start"], window["end"]), (0x4D72EE0, 0x4D73516))
        self.assertEqual(window["component"], "risk")
        self.assertEqual(window["source"]["body_sha256"], record["source_body_sha256"])
        self.assertEqual(window["target_body_sha256"], record["target_body_sha256"])

    def test_field_writer_call_and_literals(self):
        (record,) = json.loads((PACKET / "records.json").read_text())["records"]
        targets = [o["target"] for o in record["operands"]]
        self.assertEqual(targets.count("0x4e0d420"), 1)
        self.assertEqual(targets.count("0x5963a10"), 13)
        literals = {o["target"]: o["literal_bytes"] for o in record["operands"] if "literal_bytes" in o}
        self.assertEqual(literals, {"0x9169d6": 1, "0x916a25": 1, "0x9166b7": 1, "0x916a3b": 3})
        by_symbol = {}
        for o in record["operands"]:
            by_symbol.setdefault(o["probe_symbol"], set()).add(o["target"])
        self.assertTrue(all(len(v) == 1 for v in by_symbol.values()))

    def test_control_is_listed_and_logged(self):
        specs = json.loads((PACKET / "specs.json").read_text())
        self.assertEqual(specs["negatives"], [["probe", "--cfg no_company"]])
        self.assertIn("control --cfg no_company: 0x4d72ee0 lengths [281, 675, 985, 1584, 1678] against 1590, not qualified",
                      (PACKET / "offline.log").read_text())


if __name__ == "__main__":
    unittest.main()

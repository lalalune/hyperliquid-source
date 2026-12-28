"""RE-001 #3914. Full static replay and negative controls on mode dispatch."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-tracker-modes-115"


class TrackerModes(unittest.TestCase):
    def test_transcripts(self):
        for script, log in (("verify.py", "objects.log"), ("replay.py", "replay.log")):
            actual = subprocess.check_output([sys.executable, "-B", str(PACKET/script)],
                                             cwd=ROOT, text=True)
            self.assertEqual(actual, (PACKET/log).read_text())

    def test_wrong_type(self):
        v = runpy.run_path(str(PACKET / "verify.py"))
        rank, _, *rest = v["ARMS"]["kkk"]
        v["ARMS"]["kkk"] = (rank, "TrailingStopSettings", *rest)
        with self.assertRaisesRegex(ValueError, "type and variants"):
            v["paths"](v["uc"].load_target(), v["C"]["V"]["R"]["E"].Image())

    def test_wrong_number_helper(self):
        v = runpy.run_path(str(PACKET / "verify.py"))
        doc = json.loads((PACKET / "objects.json").read_bytes())
        row = doc["objects"]["0x3ef3110"]
        row["code"] = "90" + row["code"][2:]
        with self.assertRaisesRegex(ValueError, "helper"):
            v["compare"](v["uc"].load_target(), doc)

    def test_boundaries(self):
        rows = json.loads((PACKET / "cases.json").read_bytes())
        self.assertEqual(len(rows), 660)
        for key in ("kkk", "mmm"):
            selected = [row for row in rows if row[0] == key]
            self.assertEqual(sum(row[3] != "error" for row in selected), 135)
            for number, prefix in ((2**64-1, f"3 {2**64-1} "), (2**64, "error")):
                hits = [row for row in selected if str(number) in row[2]]
                self.assertEqual(len(hits), 5)
                self.assertTrue(all(row[3].startswith(prefix) for row in hits))

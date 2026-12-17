"""Info service child destructor ownership and preservation of failed comparisons."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-i3921-info-api-role-auction-drops-115"


class EmbeddedServiceDrops(unittest.TestCase):
    def test_controls(self):
        log = subprocess.check_output([sys.executable, PACKET / "verify.py", "--self-test"], text=True)
        self.assertIn("PASS 2 FDEs, 275 B", log)
        self.assertEqual(log.count("rejected "), 7)

    def test_census_candidates_preserved(self):
        windows = json.loads((ROOT / "research/byte-windows.json").read_text())["windows"]
        for row in json.loads((PACKET / "records.json").read_text())["records"]:
            window, = [w for w in windows if w["id"] == row["id"]]
            prior = window["prior_candidate"]
            i = prior["relocations"]["pointer"][1]
            original = json.loads((ROOT / prior["evidence"]).read_text())["records"][i]
            self.assertFalse(original["relocation_qualified"])
            for key in ("id", "start", "end"):
                self.assertEqual(original[key], row[key])
            self.assertEqual(original["source_body_sha256"], prior["source"]["body_sha256"])
            self.assertEqual(original["target_body_sha256"], row["target_sha256"])
            self.assertEqual(window["source"]["body_sha256"], row["source_body_sha256"])

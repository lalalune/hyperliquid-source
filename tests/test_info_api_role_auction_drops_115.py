"""Info service child destructor ownership and preservation of failed comparisons."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKET = ROOT / "research/work-items/RE-015-i3921-info-api-role-auction-drops-115"


class EmbeddedServiceDrops(unittest.TestCase):
    def test_controls(self):
        log = subprocess.check_output([sys.executable, PACKET / "verify.py", "--self-test"], text=True)
        self.assertIn("PASS 2 FDEs, 275 B", log)
        self.assertEqual(log.count("rejected "), 7)

    def test_census_candidates_preserved(self):
        registry = byte_progress.load_registry(ROOT)
        canonical_ids = {
            0x29E9B80: "node115-info-api-i3921-drop-29e9b80",
            0x29E9C80: "node115-info-api-i3921-drop-29e9c80",
        }
        for row in json.loads((PACKET / "records.json").read_text())["records"]:
            # The canonical info-api rows supersede the rejected same-extent Rayon candidates.
            window, = [w for w in registry["windows"] if w.get("target") == "node115"
                       and w["start"] == row["start"]]
            self.assertEqual(window["id"], canonical_ids[row["start"]])
            self.assertEqual((window["end"], window["component"]), (row["end"], "info-api"))
            self.assertEqual(window["target_body_sha256"], row["target_sha256"])
            cand = window["prior_candidate"] if window.get("relocations") is None and "prior_candidate" in window else window
            prior = cand["prior_candidate"]
            i = prior["relocations"]["pointer"][1]
            original = json.loads((ROOT / prior["evidence"]).read_text())["records"][i]
            self.assertFalse(original["relocation_qualified"])
            for key in ("id", "start", "end"):
                self.assertEqual(original[key], row[key])
            self.assertEqual(original["source_body_sha256"], prior["source"]["body_sha256"])
            self.assertEqual(original["target_body_sha256"], row["target_sha256"])
            self.assertEqual(cand["source"]["body_sha256"], row["source_body_sha256"])
            for path in (window["source"]["path"], window["evidence"],
                         cand["source"]["path"], cand["evidence"],
                         prior["source"]["path"], prior["evidence"]):
                self.assertEqual(registry["evidence_sha256"][path],
                                 byte_progress.digest((ROOT / path).read_bytes()))

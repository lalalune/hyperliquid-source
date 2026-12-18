"""Cache query destructor ownership and preservation of failed comparisons."""
import json
from pathlib import Path

from info_api_drop_checks import check_failed_candidate, check_owner
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-i3921-info-api-compute-drops-115"


class ComputeDrops(unittest.TestCase):
    def test_controls(self):
        log = subprocess.check_output([sys.executable, PACKET / "verify.py", "--self-test"], text=True)
        self.assertIn("PASS 2 FDEs, 276 B", log)
        self.assertEqual(log.count("rejected "), 8)

    def test_census_candidates_preserved(self):
        vault, outcome = json.loads((PACKET / "records.json").read_bytes())["records"]
        census = "RE-002-i3929-harness-same-extent-census"
        service = "RE-015-node115-info-api-service-future-drops"
        check_failed_candidate(self, vault, census, 1091)
        check_owner(self, PACKET, vault, "node115-info-api-i3921-drop-29ebd90", service, 567, 4)

        # The rematch shares the vault body but retains the old Rayon candidate.
        original = check_failed_candidate(self, outcome, census, 1152)
        window = check_owner(self, PACKET, outcome, outcome["id"], service, 567, 165,
                             evidence="RE-002-node115-harness-rematch-05/census.json", core=True)
        prior = window["prior_candidate"]
        self.assertEqual(prior["evidence"], f"research/work-items/{census}/census.json")
        self.assertEqual(prior["relocations"]["pointer"], ["records", 1152, "relocations"])
        self.assertEqual(prior["source"]["body_sha256"], original["source_body_sha256"])

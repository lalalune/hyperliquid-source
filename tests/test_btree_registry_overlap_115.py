"""MIT. Check the RE-006 BTreeMap registry-overlap accounting packet."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-btree-registry-overlap"


class RegistryOverlap(unittest.TestCase):
    def test_check_passes(self):
        r = subprocess.run([sys.executable, str(PKT / "overlap.py")], cwd=ROOT,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_recorded_counts(self):
        d = json.loads((PKT / "overlap.json").read_text())
        got = {p["work_item"].rsplit("-btree-", 1)[1]: (p["windows"], p["already_registered_windows"],
               p["net_new_bytes"]) for p in d["packets"]}
        self.assertEqual(got["search-byte-matches"], (11, 10, 146))
        self.assertEqual(got["helper-byte-matches"], (44, 44, 0))
        self.assertEqual(got["mutation-byte-matches"], (186, 186, 0))


if __name__ == "__main__":
    unittest.main()

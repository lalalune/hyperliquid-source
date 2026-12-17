"""RE-010 #3914: the node #115 two-kind signature tracker add function rebuilds outside relocation fields."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
PACKET = ROOT / "research/work-items/RE-010-node115-signature-tracker-pair-add"


class SignatureTrackerPairAdd115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [1, 2943, 2831, 2831])

    def test_registry_row(self):
        fde = json.loads((PACKET / "records.json").read_text())["functions"]["pair_add"]["fde"]
        rows = [(w["start"], w["end"]) for w in load_registry(ROOT)["windows"]
                if w["id"] == "node115-i3914-l1-shared-tracker-add-368eeb0"]
        self.assertEqual(rows, [(fde["start"], fde["end"])])


if __name__ == "__main__":
    unittest.main()

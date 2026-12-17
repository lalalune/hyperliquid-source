"""RE-010 #3914: five node #115 signature-tracker vote-set helpers rebuild outside relocation fields."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
PACKET = ROOT / "research/work-items/RE-010-node115-signature-votes-identity"


class SignatureVotesIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [5, 2336, 2148, 2148])

    def test_registry_rows(self):
        functions = json.loads((PACKET / "records.json").read_text())["functions"]
        # votes_drop is registered by node115-l1pair-variant-36d23c0.
        # Other packets also use the "votes-" id prefix, so look the five functions up by address.
        expected = [(f["fde"]["start"], f["fde"]["end"], "l1-shared") for k, f in functions.items() if k != "votes_drop"]
        self.assertEqual(len(expected), 4)
        rows = [(w["start"], w["end"], w["component"]) for w in load_registry(ROOT)["windows"]
                if any(w["start"] < end and start < w["end"] for start, end, _ in expected)]
        self.assertEqual(sorted(rows), sorted(expected))


if __name__ == "__main__":
    unittest.main()

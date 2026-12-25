"""RE-011 issue 3917: three node 115 signature tracker functions and reached library code rebuild."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-signature-trackers"


class BridgeSignatureTrackers115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [8, 11102, 10538, 10538])

    def test_registry_rows(self):
        functions = json.loads((PACKET / "records.json").read_text())["functions"]
        want_ev = str((PACKET / "records.json").relative_to(ROOT))
        rows = set()
        for w in load_registry(ROOT)["windows"]:
            cur = w
            while cur and cur.get("evidence") != want_ev:
                cur = cur.get("prior_candidate")
            if cur:
                self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                                 (cur["start"], cur["end"], cur["target_body_sha256"]))
                rows.add((w["start"], w["end"]))
        self.assertEqual(rows, {(f["fde"]["start"], f["fde"]["end"]) for f in functions.values()})


if __name__ == "__main__":
    unittest.main()

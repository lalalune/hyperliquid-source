"""RE-011 issue 3917: two node 115 signature tracker start functions rebuild."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-tracker-start"


class BridgeTrackerStart115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [2, 1007, 919, 919])

    def test_registry_rows(self):
        functions = json.loads((PACKET / "records.json").read_text())["functions"]
        rows = {(w["start"], w["end"]) for w in load_registry(ROOT)["windows"]
                if w["evidence"] == str((PACKET / "records.json").relative_to(ROOT))}
        self.assertEqual(rows, {(f["fde"]["start"], f["fde"]["end"]) for f in functions.values()})


if __name__ == "__main__":
    unittest.main()

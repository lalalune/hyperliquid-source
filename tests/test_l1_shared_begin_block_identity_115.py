"""RE-010 #3914: node #115 block-start functions 0x2bdf270 and 0x5483850 rebuild outside relocation fields."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
PACKET = ROOT / "research/work-items/RE-010-node115-begin-block-identity"


class BeginBlockIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [2, 3441, 3137, 3137])

    def test_registry_rows(self):
        functions = json.loads((PACKET / "records.json").read_text())["functions"].values()
        rows = {w["start"]: w["end"] for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-i3914-l1-shared-begin-block-")}
        self.assertEqual(rows, {f["fde"]["start"]: f["fde"]["end"] for f in functions})


if __name__ == "__main__":
    unittest.main()

"""RE-010 #3914: node #115 ladder builder 0x38bddf0 rebuilds to the target bytes outside 14 relocation fields."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-ladder-identity"


class LadderIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [569, 513, 513])

    def test_registry_row(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        row, = [w for w in reg["windows"] if w["id"] == "node115-i3914-l1-shared-ladder-38bddf0"]
        self.assertEqual((row["start"], row["end"]), (0x38bddf0, 0x38be029))
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(records["relocations"]), 14)
        self.assertTrue(records["comparison"]["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()

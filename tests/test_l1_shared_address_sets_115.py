"""RE-010 #3914: node #115 address-set initialisers 0x46e7ff0/0x46e83c0/0x46e87c0 rebuild outside relocation fields."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-chain-ext-address-sets"


class AddressSetIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]),
                         [["set1", 968, 916, 916], ["set2", 968, 916, 916], ["set3", 968, 916, 916]])

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        rows = [w for w in reg["windows"] if w["id"].startswith("node115-i3914-l1-shared-address-set-")]
        self.assertEqual(sorted((w["start"], w["end"]) for w in rows),
                         [(0x46e7ff0, 0x46e83b8), (0x46e83c0, 0x46e8788), (0x46e87c0, 0x46e8b88)])
        records = json.loads((PACKET / "records.json").read_text())
        for w in records["windows"]:
            self.assertEqual(len(w["relocations"]), 13)
            self.assertTrue(w["comparison"]["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()

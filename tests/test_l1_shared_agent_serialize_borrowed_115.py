"""RE-010 #3914: node #115 MainAgent 0x3be8ff0 and ExtraAgent 0x3be97d0 Serialize bodies for the borrowed-Vec rmp
serializer rebuild to the target bytes outside their relocation fields."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agent-serialize-borrowed-identity"


class AgentSerializeBorrowed115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]),
                         [["MainAgent", 369, 329, 329], ["ExtraAgent", 474, 422, 422]])

    def test_registry_rows(self):
        rows = []
        for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
            rows += [w for w in json.loads(path.read_text(encoding='utf-8')).get("windows", [])
                     if "serialize-borrowed" in w["id"] and w["id"].startswith("node115-i3914-l1-shared-")]
        self.assertEqual(sorted((w["start"], w["end"], w["component"]) for w in rows),
                         [(0x3be8ff0, 0x3be9161, "l1-shared"), (0x3be97d0, 0x3be99aa, "l1-shared")])
        records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        self.assertEqual([len(w["relocations"]) for w in records["windows"]], [10, 13])


if __name__ == "__main__":
    unittest.main()

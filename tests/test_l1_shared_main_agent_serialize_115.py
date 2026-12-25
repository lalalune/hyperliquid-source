"""RE-010 #3914: node #115 <MainAgent as Serialize>::serialize (Vec<u8> struct-map serializer) 0x3be8dd0 rebuilds
to the target bytes outside ten relocation fields."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-main-agent-serialize-identity"


class MainAgentSerialize115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [544, 504, 504])

    def test_registry_row(self):
        rows = []
        for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
            rows += [w for w in json.loads(path.read_text()).get("windows", [])
                     if w["id"] == "node115-i3914-l1-shared-main-agent-serialize-3be8dd0"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in rows], [(0x3be8dd0, 0x3be8ff0, "l1-shared")])
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(records["relocations"]), 10)
        cand = rows[0]
        while cand["source"]["body_sha256"] != records["source_body_sha256"] and isinstance(cand.get("prior_candidate"), dict):
            cand = cand["prior_candidate"]
        self.assertEqual(cand["source"]["body_sha256"], records["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()

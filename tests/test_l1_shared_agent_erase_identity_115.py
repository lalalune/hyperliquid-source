"""RE-010 #3914: the node #115 named-agent erase 0x3be79a0 rebuilds outside relocation fields."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
PACKET = ROOT / "research/work-items/RE-010-node115-agent-erase-identity"


class AgentEraseIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [1241, 1141, 1141])

    def test_registry_row(self):
        row, = [w for w in load_registry(ROOT)["windows"] if w["start"] == 0x3be79a0]
        self.assertEqual((row["id"], row["end"]), ("node115-i3914-l1-shared-agent-erase-3be79a0", 0x3be7e79))
        self.assertEqual(len(json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["relocations"]), 25)


if __name__ == "__main__":
    unittest.main()

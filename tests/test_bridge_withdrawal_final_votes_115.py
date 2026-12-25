"""Registration and rebuild test for RE-011-i3917-bridge-withdrawal-final-votes."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-withdrawal-final-votes"


class BridgeWithdrawalFinalVotesTests(unittest.TestCase):
    def test_rebuild(self) -> None:
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")],
                              cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True)
        self.assertEqual(proc.stdout, (PACKET / "offline.log").read_text())

    def test_window(self) -> None:
        record, = json.loads((PACKET / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/bridge-3917-dec24.json").read_text())
        row, = [w for w in shard["windows"] if w["start"] == 0x368C5B0]
        self.assertEqual((row["end"], row["component"]), (0x368D379, "l1-shared"))
        self.assertEqual(row["target_body_sha256"], record["target_sha256"])


if __name__ == "__main__":
    unittest.main()

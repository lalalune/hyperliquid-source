"""Registration and rebuild test for RE-011-i3917-bridge-remove-staking-votes."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py"))["before"]  # owners of that packet"s rows before it moved them
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-remove-staking-votes"


class BridgeRemoveStakingVotesTests(unittest.TestCase):
    def test_rebuild(self) -> None:
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")],
                              cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True)
        self.assertEqual(proc.stdout, (PACKET / "offline.log").read_text())

    def test_window(self) -> None:
        record, = json.loads((PACKET / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/bridge-3917-dec24.json").read_text())
        row, = before([w for w in shard["windows"] if w["start"] == 0x3689390])
        self.assertEqual((row["end"], row["component"]), (0x36898AB, "bridge"))
        self.assertEqual(row["target_body_sha256"], record["target_sha256"])


if __name__ == "__main__":
    unittest.main()

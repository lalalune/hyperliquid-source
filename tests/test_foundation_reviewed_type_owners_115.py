import csv
import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py"))["before"]  # owners of that packet"s rows before it moved them
l1_shared_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_moves.py"))["before"]  # owners before the moves of that packet
vaults_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-vaults-binary-inventory/vaults_moves.py"))["before"]  # owners before the moves of that packet
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-reviewed-type-owners"
# Later packets that settled an owner from callers in the ELF; their own tests check that evidence.
TRANSPORT = ROOT / "research/work-items/RE-012-node115-transport-owner-corrections"
STAKING = ROOT / "research/work-items/RE-008-i3928-staking-type-owner-chains-115"


def registry():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = {}
    for p in ["research/byte-windows.json"] + reg.get("shards", []):
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            if w.get("target") == "node115":
                out[w["id"]] = w
    return out


class ReviewedTypeOwnersTests(unittest.TestCase):
    def test_replay_matches_committed_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(PACKET / "verify.py"), "--out", tmp], check=True, cwd=ROOT,
                           capture_output=True)
            for name in ("review.tsv", "summary.json"):
                self.assertEqual((Path(tmp) / name).read_text(), (PACKET / name).read_text(), name)

    def test_moved_windows_sit_with_transport(self):
        reg = registry()
        moved = list(csv.DictReader((PACKET / "moved.tsv").open(), delimiter="\t"))
        self.assertEqual(len(moved), 3)
        restore = runpy.run_path(str(TRANSPORT / "corrections.py"))["restore"]
        for r in moved:
            w, = restore(before([reg[r["window_id"]]]))
            self.assertEqual(w["component"], "transport")
            self.assertFalse(w.get("dependency"))
            self.assertIn("GossipPriorityGasAuctionChange", w["label"])

    def test_unsettled_owners_stay(self):
        reg = registry()
        rows = list(csv.DictReader((PACKET / "review.tsv").open(), delimiter="\t"))
        kept = [r for r in rows if r["verdict"].startswith("kept")]
        self.assertEqual(len(kept), 64)
        # Staking settled its PendingWithdrawals readers by their callers, so those rows have an owner now.
        settled = {r["reader"] for r in csv.DictReader((STAKING / "readers.tsv").open(), delimiter="\t")}
        for r in kept:
            owner = "foundation"
            if r["start_va"] in settled:
                self.assertEqual(r["type"], "PendingWithdrawals")
                owner = "staking"
            self.assertEqual(before(vaults_before(l1_shared_before([reg[r["window_id"]]])))[0]["component"], owner, r["window_id"])


if __name__ == "__main__":
    unittest.main()

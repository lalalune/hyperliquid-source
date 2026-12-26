import csv
import json
import re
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
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-reader-caller-owners"


def registry():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = {}
    for p in ["research/byte-windows.json"] + reg.get("shards", []):
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            if w.get("target") == "node115":
                out[w["id"]] = w
    return out


class ReaderCallerOwnersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reg = {w["id"]: w for w in before(vaults_before(l1_shared_before(registry().values())))}
        cls.review = list(csv.DictReader((PACKET / "review.tsv").open(), delimiter="\t"))

    def test_replay_matches_committed_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(PACKET / "verify.py"), "--out", tmp], check=True, cwd=ROOT,
                           capture_output=True)
            for name in ("review.tsv", "summary.json"):
                self.assertEqual((Path(tmp) / name).read_text(), (PACKET / name).read_text(), name)

    def test_counts(self):
        s = json.loads((PACKET / "summary.json").read_text())
        self.assertEqual(s["generic_windows"], 442)
        self.assertEqual(s["moved_windows"], 150)
        self.assertEqual(sum(r["verdict"] == "owner verified" for r in self.review), 150)

    def test_verified_windows_sit_with_the_type_owner(self):
        # Staking later took two kept PendingWithdrawals readers with caller evidence of its own.
        as_reviewed = runpy.run_path(str(PACKET / "verify.py"))["as_reviewed"]
        moved = {r["window_id"] for r in self.review if as_reviewed(self.reg[r["window_id"]]) != self.reg[r["window_id"]]}
        self.assertLessEqual(moved, {"elf-rmp-action-readers-1b9b820", "elf-rmp-action-readers-4936050"})
        for r in self.review:
            w = as_reviewed(self.reg[r["window_id"]])
            if r["verdict"] != "owner verified":
                self.assertEqual(w["component"], "foundation", r["window_id"])
                continue
            t = r["graph_types"] if not r["own_types"] else r["own_types"]
            self.assertEqual(w["component"], r["owner"].split(":", 1)[1], r["window_id"])
            self.assertIn(t, r["model_role"], r["window_id"])
            self.assertRegex(w["label"], r"^(MessagePack|JSON) (reader|field visitor) of %s \(0x[0-9a-f]+\)$" % re.escape(t))
            self.assertFalse(w.get("dependency"), r["window_id"])


if __name__ == "__main__":
    unittest.main()

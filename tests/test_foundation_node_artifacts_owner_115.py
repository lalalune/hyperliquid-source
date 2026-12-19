import csv
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-node-artifacts-owner"
TARGET = ROOT / "artifacts/node/115/hl-node"


def registry():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = {}
    for p in ["research/byte-windows.json"] + reg.get("shards", []):
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            if w.get("target") == "node115":
                out[w["id"]] = w
    return out


class NodeArtifactsOwnerTests(unittest.TestCase):
    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "target binary is not present")
    def test_replay_matches_committed_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(PACKET / "verify.py"), "--out", tmp], check=True, cwd=ROOT,
                           capture_output=True)
            for name in ("review.tsv", "summary.json"):
                self.assertEqual((Path(tmp) / name).read_text(), (PACKET / name).read_text(), name)

    def test_moved_windows_sit_with_node_runtime(self):
        reg = registry()
        moved = list(csv.DictReader((PACKET / "moved.tsv").open(), delimiter="\t"))
        self.assertEqual(len(moved), 23)
        table = {r["window_id"]: r for r in csv.DictReader(
            (ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv").open(), delimiter="\t")}
        for r in moved:
            w = reg[r["window_id"]]
            self.assertEqual(w["component"], "node-runtime")
            self.assertEqual(table[r["window_id"]]["old_component"], "foundation")
            self.assertEqual(table[r["window_id"]]["new_dependency"], w.get("dependency", ""))
        self.assertEqual(reg["node115-p01-indexed-artifact-14ff880"]["dependency"], "vendored-crates")

    def test_kept_window_stays(self):
        rows = list(csv.DictReader((PACKET / "review.tsv").open(), delimiter="\t"))
        kept = [r["window_id"] for r in rows if r["verdict"].startswith("kept")]
        self.assertEqual(len(kept), 1)
        self.assertEqual(registry()[kept[0]]["component"], "foundation")

    def test_manifest(self):
        listed = dict(reversed(line.split("  ")) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file() and p.name != "MANIFEST.sha256"})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()

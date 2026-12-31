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
            self.assertEqual((Path(tmp) / "summary.json").read_text(), (PACKET / "summary.json").read_text(), "summary.json")
            with (PACKET / "review.tsv").open() as old_fh, (Path(tmp) / "review.tsv").open() as new_fh:
                old_reader = csv.DictReader(old_fh, delimiter="\t")
                new_reader = csv.DictReader(new_fh, delimiter="\t")
                self.assertEqual(new_reader.fieldnames, old_reader.fieldnames)
                old_rows, new_rows = list(old_reader), list(new_reader)
            self.assertEqual(len(new_rows), len(old_rows))
            for old_r, new_r in zip(old_rows, new_rows):
                for col in ("window_id", "start_va", "size", "verdict"):
                    self.assertEqual(new_r[col], old_r[col], (old_r["window_id"], col))
                old_ev = [x for x in old_r["evidence"].split("; ") if x]
                new_ev = [x for x in new_r["evidence"].split("; ") if x]
                # Newly registered caller/callee windows may add extra call edges without losing any recorded witness.
                for item in old_ev:
                    self.assertIn(item, new_ev, (old_r["window_id"], item))
                for extra in set(new_ev) - set(old_ev):
                    self.assertTrue(extra.startswith(("called ", "call ")), (old_r["window_id"], extra))

    def test_moved_windows_sit_with_node_runtime(self):
        reg = registry()
        with (PACKET / "moved.tsv").open() as fh:
            moved = list(csv.DictReader(fh, delimiter="\t"))
        self.assertEqual(len(moved), 23)
        with (ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv").open() as fh:
            table = {r["window_id"]: r for r in csv.DictReader(fh, delimiter="\t")}
        for r in moved:
            w = reg[r["window_id"]]
            self.assertEqual(w["component"], "node-runtime")
            self.assertEqual(table[r["window_id"]]["old_component"], "foundation")
            self.assertEqual(table[r["window_id"]]["new_dependency"], w.get("dependency", ""))
        self.assertEqual(reg["node115-p01-indexed-artifact-14ff880"]["dependency"], "vendored-crates")

    def test_kept_window_stays(self):
        with (PACKET / "review.tsv").open() as fh:
            rows = list(csv.DictReader(fh, delimiter="\t"))
        kept = [r["window_id"] for r in rows if r["verdict"].startswith("kept")]
        self.assertEqual(len(kept), 1)
        self.assertEqual(registry()[kept[0]]["component"], "foundation")

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-node-artifacts-owner/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'candidates.tsv', 'moved.tsv', 'offline.log', 'review.tsv', 'summary.json', 'verify.py'])
        listed = dict(reversed(line.split("  ")) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file() and p.name != "MANIFEST.sha256"})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()

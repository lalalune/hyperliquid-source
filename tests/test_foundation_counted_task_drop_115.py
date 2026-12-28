"""Replay RE-001-node115-foundation-counted-task-drop against node #115 (#3906): by-value drop of a counted task."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-counted-task-drop"


class CountedTaskDrop(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-counted-task-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['./README.md', './bodies.bin', './callers.py', './harness/Cargo.lock', './harness/Cargo.toml', './harness/share-generics.sh', './harness/src/main.rs', './offline.log', './packet.json', './rebuild.py', './records.json', './up/Cargo.toml', './up/src/lib.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay_and_registry(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        totals = json.loads(run.stdout.splitlines()[0])
        self.assertEqual((totals["functions"], totals["bytes"], totals["raw_equal_bytes"]), (1, 167, 145))
        self.assertIn("negative controls rejected: 5", run.stdout)
        packet = json.loads((PACKET / "packet.json").read_text())
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([r["start"] for r in records], [0x15dbd20])
        windows = json.loads((ROOT / packet["shard"]).read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], sorted((r["start"], r["end"]) for r in records))
        self.assertTrue(all(w["component"] == "foundation" for w in windows))
        self.assertTrue(all("layout stand-in" in w["label"] for w in windows))

    def test_callees(self):
        record = json.loads((PACKET / "records.json").read_text())["records"][0]
        targets = {c[2] for c in record["callees"]}
        for at in ("0x15c33c0", "0x15e7680", "0x635de30"):
            self.assertIn(at, targets)


if __name__ == "__main__":
    unittest.main()

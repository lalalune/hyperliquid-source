"""Replay RE-001-node115-foundation-spot-user-state-drop against node #115 (#3906): drop_in_place::<Option<SpotUserState>>."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-spot-user-state-drop"


class SpotUserStateDrop(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-spot-user-state-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['./README.md', './bodies.bin', './callers.py', './harness/Cargo.lock', './harness/Cargo.toml', './harness/src/main.rs', './offline.log', './packet.json', './rebuild.py', './records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay_and_registry(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        totals = json.loads(run.stdout.splitlines()[0])
        self.assertEqual((totals["functions"], totals["bytes"], totals["raw_equal_bytes"]), (1, 282, 254))
        self.assertIn("negative controls rejected: 5", run.stdout)
        packet = json.loads((PACKET / "packet.json").read_text())
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual(sorted(r["start"] for r in records), [0x2ac5760])
        windows = json.loads((ROOT / packet["shard"]).read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], sorted((r["start"], r["end"]) for r in records))
        self.assertTrue(all(w["component"] == "foundation" and w["dependency"] == "rust-core" for w in windows))
        self.assertTrue(all("layout stand-in row types" in w["label"] for w in windows))

    def test_callees(self):
        record = json.loads((PACKET / "records.json").read_text())["records"][0]
        rows = {c[2]: (c[1], c[3]) for c in record["callees"]}
        self.assertEqual(rows["0x2441210"], (938, 938))
        self.assertEqual(rows["0x2470e10"], (849, 849))
        self.assertEqual(rows["0x2ab9b50"], (43, 43))


if __name__ == "__main__":
    unittest.main()

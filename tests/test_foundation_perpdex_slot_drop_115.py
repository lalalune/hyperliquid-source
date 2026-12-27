"""Replay RE-001-node115-foundation-perpdex-slot-drop against node #115 (#3906): drop of the boxed PerpDex slot enum."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-perpdex-slot-drop"


class PerpDexSlotDrop(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-perpdex-slot-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['./README.md', './bodies.bin', './callers.py', './harness/Cargo.lock', './harness/Cargo.toml', './harness/src/main.rs', './offline.log', './packet.json', './rebuild.py', './records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay_and_registry(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        totals = json.loads(run.stdout.splitlines()[0])
        self.assertEqual((totals["functions"], totals["bytes"], totals["raw_equal_bytes"]), (2, 856, 701))
        self.assertIn("negative controls rejected: 5", run.stdout)
        packet = json.loads((PACKET / "packet.json").read_text())
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual(sorted(r["start"] for r in records), [0x2ca0070, 0x563b980])
        windows = json.loads((ROOT / packet["shard"]).read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], sorted((r["start"], r["end"]) for r in records))
        self.assertTrue(all(w["component"] == "foundation" and w["dependency"] == "rust-core" for w in windows))
        self.assertTrue(all("layout stand-in" in w["label"] for w in windows))

    def test_callees_are_the_perp_dex_field_drops(self):
        records = {r["start"]: r for r in json.loads((PACKET / "records.json").read_text())["records"]}
        targets = {c[2] for c in records[0x2ca0070]["callees"]}
        for at in ("0x2315540", "0x2c99040", "0x2c85d40", "0x2477d80", "0x24f9a60", "0x2c83960", "0x2c9f7f0"):
            self.assertIn(at, targets)


if __name__ == "__main__":
    unittest.main()

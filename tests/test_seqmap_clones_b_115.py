"""Three more out-of-line IndexMap clones of node #115 (issue 3912)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-seqmap-clones-b"


class SeqMapClones(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-seqmap-clones-b/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'clones.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/c/Cargo.toml', 'harness/c/src/lib.rs', 'harness/d/Cargo.toml', 'harness/d/src/lib.rs', 'harness/l/Cargo.toml', 'harness/l/src/action_variants.rs', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/maps.rs', 'harness/l/src/misc.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/prealloc.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertNotIn("target", Path(name).parts, name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "clones.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(EXPECT, run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        stored = json.loads((PACKET / "census.json").read_text())["windows"]
        skip = set(plan.get("already_registered", dict()).get("starts", []))
        stored = [w for w in stored if w["start"] not in skip]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(w["start"], w["end"]) for w in stored])
        for row, w in zip(rows, stored):
            self.assertEqual((row["component"], row.get("dependency")), (w["component"], w["dependency"]))


EXPECT = "3 windows 1323 bytes 1190 raw-equal 3 bodies"

if __name__ == "__main__":
    unittest.main()

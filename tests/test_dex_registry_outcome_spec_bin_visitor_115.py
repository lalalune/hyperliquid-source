"""OutcomeSpec and Book MessagePack readers over bin bytes in node #115 (issue 3920)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3920-outcome-spec-bin-visitors"


class OutcomeSpecBinVisitor(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3920-outcome-spec-bin-visitors/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'harness-book/Cargo.lock', 'harness-book/Cargo.toml', 'harness-book/b/Cargo.toml', 'harness-book/b/src/main.rs', 'harness-book/l/Cargo.toml', 'harness-book/l/src/lib.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'offline.log', 'plan.json', 'visit.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_window(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "visit.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("3 windows 660 bytes 543 raw-equal 1 bodies", run.stdout)
        self.assertIn("0x1864ff0 220 dex-registry struct OutcomeSpec with 5 elements 181", run.stdout)
        self.assertIn("0x1827e00 220 orderbook struct Book with 8 elements 181", run.stdout)
        self.assertIn("0x1827ee0 220 orderbook struct Book with 8 elements 181", run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        stored = json.loads((PACKET / "census.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(w["start"], w["end"]) for w in stored])
        self.assertEqual({w["component"] for w in rows}, {"exchange", "orderbook"})  # 0x1864ff0 moved by RE-007-node115-dex-registry-outcome-owners


if __name__ == "__main__":
    unittest.main()

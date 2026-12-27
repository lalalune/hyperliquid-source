"""Outcome question info record builders 0x2f17210 and 0x2f173b0 in node 115 (issue 3920)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3920-dex-info-record-builders"


class QuestionInfo(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'bodies.bin', 'build.py', 'census.json', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'harness/u/Cargo.toml', 'harness/u/src/err.rs', 'harness/u/src/lib.rs', 'offline.log', 'plan.json', 'README.md'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_window(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "build.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("2 windows 958 bytes 858 raw-equal", run.stdout)
        self.assertIn("0x2f17210 409 info-api 361", run.stdout)
        self.assertIn("0x2f173b0 549 info-api 497", run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        stored = json.loads((PACKET / "census.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(w["start"], w["end"]) for w in stored])
        self.assertEqual({w["component"] for w in rows}, {"info-api"})


if __name__ == "__main__":
    unittest.main()

"""RE-007 #3916: second set of serde field visitors of node 115, checked against the captured bytes."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-serde-field-visitors-2"


class SerdeFieldVisitors2_115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-serde-field-visitors-2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'leads.log', 'offline.log', 'records.json', 'register.py', 'verify.py', 'windows.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_committed_bodies_and_bindings(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("total  29 14685 14534", run.stdout)

    def test_registered_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/serde-field-visitors-2.json").read_text())["windows"]
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual({(w["id"], w["start"], w["end"]) for w in shard}, {(r["id"], r["start"], r["end"]) for r in records})


if __name__ == "__main__":
    unittest.main()

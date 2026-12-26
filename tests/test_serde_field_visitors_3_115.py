"""RE-007 #3916: third set of serde field visitors of node 115, checked against the captured bytes."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-serde-field-visitors-3"


class SerdeFieldVisitors3_115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'offline.log', 'records.json', 'register.py', 'verify.py', 'windows.json'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_committed_bodies_and_bindings(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("total  8 2695 2623", run.stdout)

    def test_registered_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/serde-field-visitors-3.json").read_text())["windows"]
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual({(w["id"], w["start"], w["end"]) for w in shard}, {(r["id"], r["start"], r["end"]) for r in records})


if __name__ == "__main__":
    unittest.main()

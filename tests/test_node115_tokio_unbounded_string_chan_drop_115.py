import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-tokio-unbounded-string-chan-drop"


class Node115TokioUnboundedStringChanDrop(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'targets.json', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").is_file(), "node 115 artifact not fetched")
    def test_bodies_and_destinations(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertIn("PASS 1 windows, 227 B, 1 distinct bodies, 211 non-relocation bytes equal", r.stdout)


if __name__ == "__main__":
    unittest.main()

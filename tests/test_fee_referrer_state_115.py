"""RE-004 issue 3913: replay the referral state serializer packet (6 windows, 5216 B)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-fee-referrer-state"


class FeeReferrerStateTests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-fee-referrer-state/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'harness/a/Cargo.lock', 'harness/a/Cargo.toml', 'harness/a/src/lib.rs', 'harness/b/Cargo.lock', 'harness/b/Cargo.toml', 'harness/b/src/lib.rs', 'harness/c/Cargo.lock', 'harness/c/Cargo.toml', 'harness/c/src/lib.rs', 'negative.sh', 'offline.log', 'plan.json', 'select.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        out = subprocess.run([sys.executable, "-P", str(PACKET / "select.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("verified 6 windows 5216 bytes 4667 raw-equal", out)


if __name__ == "__main__":
    unittest.main()

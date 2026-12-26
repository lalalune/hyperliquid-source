"""RE-002 node 115 rust-core owner corrections 3: 119 drop_in_place windows carry rust-core."""
import hashlib, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-core-owner-corrections-3'


class CoreOwnerCorrections3(unittest.TestCase):
    def test_check_passes(self):
        out = subprocess.run([sys.executable, str(PACKET / 'correct.py')], capture_output=True, text=True, check=True).stdout
        self.assertIn('total 119 windows 25864 bytes now rust-core; 0 windows and 0 prior_candidate copies changed', out)

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if line.strip()}, {'README.md', 'correct.py', 'offline.log', 'owners.json'})
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()

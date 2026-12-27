"""RE-011 #3929: the credit of a bridge deposit must be what the #115 code does."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-bridge-deposit-credit'


class BridgeDepositCredit115(unittest.TestCase):
    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'needs the #115 binary')
    def test_interpreted_code_follows_the_rule(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('59 cases; 4/4 byte patches change the result; 10 anchors', run.stdout)

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'mutants.py', 'offline.log', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ')
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()

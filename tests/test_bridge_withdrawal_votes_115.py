"""RE-011 #3929: the withdrawal vote table must equal what the #115 code does."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-bridge-withdrawal-votes'


class BridgeWithdrawalVotes115(unittest.TestCase):
    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'needs the #115 binary')
    def test_interpreted_code_gives_the_committed_table(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('73 scenarios, 1184 steps; vote limit checked; 7/7 byte patches', run.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-bridge-withdrawal-votes/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'mutants.py', 'offline.log', 'oracle.tsv', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ')
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()

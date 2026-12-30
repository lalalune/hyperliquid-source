"""RE-011 #3929: the validator-set vote and request-hash tables must equal what #115 does."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-bridge-validator-set-votes"


class BridgeValidatorSetVotes115(unittest.TestCase):
    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "needs the #115 binary")
    def test_interpreted_code_gives_the_committed_tables(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("63 scenarios, 1336 steps; vote limits checked; 8/8 byte patches change the result", run.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-bridge-validator-set-votes/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'oracle.tsv', 'requests.tsv', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()

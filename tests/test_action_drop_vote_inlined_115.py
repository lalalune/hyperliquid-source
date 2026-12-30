"""RE-005 #3927: the Action destructor 0x2ab23d0 of node #115 and its jump tables."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3927-action-drop-vote-inlined"


class ActionDropVoteInlined115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3927-action-drop-vote-inlined/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'check.py', 'comparison.json', 'offline.log', 'run.sh', 'tables.bin'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_against_target(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "check.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, (PACKET / "offline.log").read_text())


if __name__ == "__main__":
    unittest.main()

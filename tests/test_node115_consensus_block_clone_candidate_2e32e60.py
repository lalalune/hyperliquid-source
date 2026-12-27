import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-block-clone-candidate-2e32e60"


class ConsensusBlockCloneCandidate(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-consensus-block-clone-candidate-2e32e60/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'insn_diff.py', 'offline.log', 'rebuilt.bin', 'records.json', 'source/node.rs', 'source/rules.rs', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_comparison_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("1133 bytes, 848 raw-equal, 221 bytes differ outside relocation fields in 30 runs, "
                      "16/16 relocations reach the expected #115 destination", run.stdout)
        self.assertIn("1069 corruption controls passed", run.stdout)
        self.assertIn("RESULT unmatched same-extent candidate", run.stdout)


if __name__ == "__main__":
    unittest.main()

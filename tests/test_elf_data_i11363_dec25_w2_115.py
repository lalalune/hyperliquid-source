"""RE-003 #11363 dec25 w2: exception tables of registered functions from offline rebuilds."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-003-i11363-elf-data-dec25-w2'


class ElfData11363Dec25W2(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-003-i11363-elf-data-dec25-w2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'builds.tsv', 'cargo_shim.py', 'harvest.py', 'lsda.bin', 'offline.log', 'records.tsv', 'register.py', 'replay.py', 'summary.json'])
        lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        self.assertEqual({line.split()[1] for line in lines},
                         {p.name for p in PACKET.iterdir() if p.is_file()} - {'MANIFEST.sha256'})
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def run_tool(self, flag):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'register.py'), flag], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return run.stdout

    def test_records_follow_from_the_committed_files(self):
        self.assertIn('records recomputed', self.run_tool('--check'))

    def test_corrupted_records_are_refused(self):
        out = self.run_tool('--self-test')
        self.assertGreaterEqual(out.count('rejected: '), 6)
        self.assertIn('self-test passed', out)


if __name__ == '__main__':
    unittest.main()

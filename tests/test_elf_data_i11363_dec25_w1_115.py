"""RE-003 #11363 dec25 w1: .rela.dyn records predicted from offline builds and code operands."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-003-i11363-elf-data-dec25-w1'


class ElfData11363Dec25W1(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-003-i11363-elf-data-dec25-w1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'builds.tsv', 'forward.py', 'offline.log', 'packet.py', 'predictions.tsv', 'rela.bin', 'summary.json'])
        lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        self.assertEqual({line.split()[1] for line in lines},
                         {p.name for p in PACKET.iterdir() if p.is_file()} - {'MANIFEST.sha256'})
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_and_controls(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'packet.py'), '--self-test'], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout.count('control ok'), 5)

    def test_engine_does_not_read_the_answer(self):
        code = (PACKET / 'forward.py').read_text().split('"""', 2)[2]
        self.assertNotIn('rela.dyn', code)


if __name__ == '__main__':
    unittest.main()

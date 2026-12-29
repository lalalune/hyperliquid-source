import hashlib
import subprocess
import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-rust-std-lead-routing'


class RustStdLeadRouting(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-rust-std-lead-routing/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['./README.md', './leads.tsv', './offline.log', './route.py', './routes.tsv', './totals.py', './vtable.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            data = (PACKET / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest, name)

    def test_binary_columns_reproduce(self):
        out = subprocess.run([sys.executable, str(PACKET / 'route.py'), '--check'], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(out.returncode, 0, out.stderr + out.stdout)
        self.assertIn('127 leads', out.stdout)

    def test_totals(self):
        rows = [l.split('\t') for l in (PACKET / 'routes.tsv').read_text().splitlines()[1:]]
        self.assertEqual(len(rows), 127)
        self.assertEqual(sum(int(r[1]) for r in rows), 196809)


if __name__ == '__main__':
    unittest.main()

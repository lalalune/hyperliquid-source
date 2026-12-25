"""RE-002 #11363: .rela.dyn records predicted from the RocksDB/Snappy source link."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'research/work-items/RE-002-i11363-rela-dyn-rocksdb-vtables/predict.py'


def run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=ROOT, capture_output=True, text=True)


class RelaDynRocksdb(unittest.TestCase):
    def test_check_reproduces(self):
        out = run('--check')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('7680 records (184320 B) recomputed and equal to the node in 4 windows', out.stdout)

    def test_corruptions_rejected(self):
        out = run('--self-test')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('7 corruptions rejected, uncorrupted control accepted', out.stdout)


if __name__ == '__main__':
    unittest.main()

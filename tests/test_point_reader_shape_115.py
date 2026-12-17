import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO / 'research' / 'work-items' / 'RE-009-node115-point-reader-shape'
BIN = REPO / 'artifacts' / 'node' / '115' / 'hl-node'


class TestPointReaderShape115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        res = subprocess.run(['sha256sum', '-c', 'MANIFEST.sha256'], cwd=PACKET_DIR,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    def test_log_records_both_builds(self) -> None:
        log = (PACKET_DIR / 'offline.log').read_text()
        self.assertIn('baseline: model 257 B, target 394 B', log)
        self.assertIn('patched: model 361 B, target 394 B', log)
        self.assertIn('STATIC PASS', log)

    @unittest.skipUnless(BIN.exists(), 'captured binary not present')
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, '-B', str(PACKET_DIR / 'verify.py')], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn('STATIC PASS', res.stdout)


if __name__ == '__main__':
    unittest.main()

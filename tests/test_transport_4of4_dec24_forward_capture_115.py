"""Offline checks of RE-006-node115-transport-4of4-dec24-forward-capture."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-forward-capture'


class ForwardCapture(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-forward-capture/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/app.rs', 'harness/capture.rs', 'offline.log', 'records.json', 'results.tsv', 'shared.json', 'verify.py'])

    def test_no_llvm_option(self):
        text = (PACKET / 'verify.py').read_text()
        self.assertNotIn('llvm-args', text)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 10)
        self.assertIn('upstream crate: 128 bytes, #115 has 123', run.stdout)


if __name__ == '__main__':
    unittest.main()

"""Offline checks of RE-006-node115-transport-4of4-dec24-unwind-wave5."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave5'


class TransportUnwindWave5(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave5/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/getters/Cargo.lock', 'harness/getters/Cargo.toml', 'harness/getters/main.rs', 'harness/sampler/Cargo.lock', 'harness/sampler/Cargo.toml', 'harness/sampler/lib.rs', 'harness/site-entry/Cargo.lock', 'harness/site-entry/Cargo.toml', 'harness/two-pass/lib.rs', 'harness/two-pass/main.rs', 'offline.log', 'records.json', 'results.tsv', 'verify.py'])

    def test_lock_files_name_no_registry(self):
        locks = list(PACKET.rglob('Cargo.lock'))
        self.assertTrue(locks)
        for lock in locks:
            self.assertNotIn('registry+', lock.read_text(), lock)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        self.assertEqual(len(json.loads((PACKET / 'records.json').read_text())), 12)
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 10)


if __name__ == '__main__':
    unittest.main()

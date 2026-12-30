"""Offline checks of RE-009-node115-storage-4of4-dec24-analyze-legacy."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-storage-4of4-dec24-analyze-legacy'
SHARD = ROOT / 'research/byte-windows/serialization-mod-dec24-storage-callees.json'


class AnalyzeLegacy(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-storage-4of4-dec24-analyze-legacy/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'placed.bin', 'records.json', 'unwind/records.json', 'unwind/results.tsv', 'verify.py'])

    def test_lock_file_names_no_registry(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())

    def test_window_is_the_placed_body(self):
        w, = [w for w in json.loads(SHARD.read_text())['windows'] if w['start'] == 0x5bde030]
        body = (PACKET / 'placed.bin').read_bytes()
        self.assertEqual((w['component'], w['dependency']), ('foundation', 'vendored-crates'))
        self.assertEqual({w['end'] - w['start'], w['source']['length'], len(body)}, {1346})
        self.assertEqual({hashlib.sha256(body).hexdigest()}, {w['target_body_sha256'], w['source']['body_sha256']})

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 22)


if __name__ == '__main__':
    unittest.main()

"""Offline checks of RE-006-node115-transport-4of4-dec24-data-wave2."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-data-wave2'


class Data(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-data-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compiled.bin', 'harness/alert-decoder/Cargo.lock', 'harness/alert-decoder/Cargo.toml', 'harness/alert-decoder/model/Cargo.toml', 'harness/body/Cargo.lock', 'harness/body/Cargo.toml', 'harness/greeting-debug/Cargo.lock', 'harness/greeting-debug/Cargo.toml', 'harness/greeting-debug/main.rs', 'harness/lz4-decoder/Cargo.lock', 'harness/lz4-decoder/Cargo.toml', 'harness/lz4-decoder/triple.rs', 'harness/timed/Cargo.lock', 'harness/timed/Cargo.toml', 'harness/vendor/lz4_flex-0.11.6/Cargo.toml', 'harness/vendor/lz4_flex-0.11.6/LICENSE', 'harness/vendor/lz4_flex-0.11.6/src/block/compress.rs', 'harness/vendor/lz4_flex-0.11.6/src/block/decompress.rs', 'harness/vendor/lz4_flex-0.11.6/src/block/decompress_safe.rs', 'harness/vendor/lz4_flex-0.11.6/src/block/hashtable.rs', 'harness/vendor/lz4_flex-0.11.6/src/block/mod.rs', 'harness/vendor/lz4_flex-0.11.6/src/fastcpy.rs', 'harness/vendor/lz4_flex-0.11.6/src/fastcpy_unsafe.rs', 'harness/vendor/lz4_flex-0.11.6/src/frame/compress.rs', 'harness/vendor/lz4_flex-0.11.6/src/frame/decompress.rs', 'harness/vendor/lz4_flex-0.11.6/src/frame/header.rs', 'harness/vendor/lz4_flex-0.11.6/src/frame/mod.rs', 'harness/vendor/lz4_flex-0.11.6/src/lib.rs', 'harness/vendor/lz4_flex-0.11.6/src/sink.rs', 'harness/vendor/lz4_flex-0.14.0/Cargo.toml', 'harness/vendor/lz4_flex-0.14.0/LICENSE', 'harness/vendor/lz4_flex-0.14.0/src/block/compress.rs', 'harness/vendor/lz4_flex-0.14.0/src/block/decompress.rs', 'harness/vendor/lz4_flex-0.14.0/src/block/decompress_safe.rs', 'harness/vendor/lz4_flex-0.14.0/src/block/hashtable.rs', 'harness/vendor/lz4_flex-0.14.0/src/block/mod.rs', 'harness/vendor/lz4_flex-0.14.0/src/fastcpy.rs', 'harness/vendor/lz4_flex-0.14.0/src/fastcpy_unsafe.rs', 'harness/vendor/lz4_flex-0.14.0/src/frame/compress.rs', 'harness/vendor/lz4_flex-0.14.0/src/frame/decompress.rs', 'harness/vendor/lz4_flex-0.14.0/src/frame/header.rs', 'harness/vendor/lz4_flex-0.14.0/src/frame/mod.rs', 'harness/vendor/lz4_flex-0.14.0/src/lib.rs', 'harness/vendor/lz4_flex-0.14.0/src/sink.rs', 'offline.log', 'records.json', 'verify.py'])
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    def test_lock_files_name_no_registry(self):
        for lock in PACKET.rglob('Cargo.lock'):
            self.assertNotIn('registry+', lock.read_text(), lock)

    def test_the_shard_and_its_evidence_are_registered(self):
        registry = json.loads((ROOT / 'research/data-windows.json').read_text())
        self.assertIn('research/data-windows/fp-transport-4of4-dec24-data-wave2.json', registry['shards'])
        for name in ('compiled.bin', 'records.json'):
            digest = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertEqual(registry['evidence_sha256'][str((PACKET / name).relative_to(ROOT))], digest)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_items_equal_the_node_and_controls_are_rejected(self):
        self.assertEqual(len(json.loads((PACKET / 'records.json').read_text())), 62)
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 10)


if __name__ == '__main__':
    unittest.main()

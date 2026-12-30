"""Offline checks of RE-009-i3910-storage-dec24-unwind-wave4."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-storage-dec24-unwind-wave4'


class StorageI3910UnwindWave4(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-dec24-unwind-wave4/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/adhoc.rs', 'harness/anyhow/Cargo.lock', 'harness/anyhow/Cargo.toml', 'harness/evm-block/Cargo.lock', 'harness/evm-block/Cargo.toml', 'harness/evm-block/hlevm/Cargo.toml', 'harness/evm-block/lib.rs', 'harness/evm-block/rethp/Cargo.toml', 'harness/join/Cargo.lock', 'harness/join/Cargo.toml', 'harness/join/lib.rs', 'harness/point/Cargo.lock', 'harness/point/Cargo.toml', 'harness/rocks/Cargo.lock', 'harness/rocks/Cargo.toml', 'harness/route-writer/Cargo.lock', 'harness/snapshot/Cargo.lock', 'harness/snapshot/Cargo.toml', 'harness/snapshot/lib.rs', 'harness/tree/Cargo.lock', 'harness/tree/Cargo.toml', 'harness/tree/lib.rs', 'harness/write/Cargo.lock', 'harness/write/Cargo.toml', 'harness/write/lib.rs', 'offline.log', 'records.json', 'results.tsv', 'verify.py'])

    def test_lock_files_name_no_registry(self):
        locks = sorted(PACKET.rglob('Cargo.lock'))
        self.assertEqual(len(locks), 9)
        for lock in locks:
            self.assertNotIn('registry+', lock.read_text(), str(lock))

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        rows = json.loads((PACKET / 'records.json').read_text())
        self.assertEqual(len(rows), 24)
        self.assertIn('0x1696780', [r['start'] for r in rows])
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 10)


if __name__ == '__main__':
    unittest.main()

"""Offline checks of RE-006-node115-transport-unwind-closure-dec24."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-unwind-closure-dec24'


class TransportUnwindClosure(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-unwind-closure-dec24/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'accept/Cargo.lock', 'accept/Cargo.toml', 'closure.py', 'connect/Cargo.lock', 'connect/Cargo.toml', 'offline.log', 'records.json', 'request-inlined/Cargo.lock', 'request-inlined/Cargo.toml', 'request-polls/Cargo.lock', 'request-polls/Cargo.toml', 'results.tsv', 'stubs/lz4_flex/Cargo.toml', 'stubs/lz4_flex/src/lib.rs', 'stubs/windows-link/Cargo.toml', 'stubs/windows-link/src/lib.rs', 'stubs/windows-sys/Cargo.toml', 'stubs/windows-sys/src/lib.rs', 'verify.py'])

    def test_lock_files_name_no_registry(self):
        locks = list(PACKET.rglob('Cargo.lock'))
        self.assertTrue(locks)
        for lock in locks:
            self.assertNotIn('registry+', lock.read_text(), lock)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        self.assertEqual(len(json.loads((PACKET / 'records.json').read_text())), 9)
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 10)


if __name__ == '__main__':
    unittest.main()

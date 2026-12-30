"""Offline checks of RE-006-node115-transport-4of4-dec24-endpoint-getters."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-endpoint-getters'


class EndpointGetters(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-endpoint-getters/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'exported.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/heap/Cargo.toml', 'harness/heap/lib.rs', 'harness/main.rs', 'harness/registry/Cargo.toml', 'harness/registry/keys.rs', 'harness/registry/lib.rs', 'harness/registry/lz4_stats.rs', 'harness/registry/tcp_stream.rs', 'harness/registry/traffic_recorder.rs', 'offline.log', 'records.json', 'results.tsv', 'verify.py'])
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    def test_no_llvm_option_and_no_registry(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())
        text = (PACKET / 'verify.py').read_text()
        self.assertNotIn('llvm-args', text)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 10)
        self.assertIn('the compression getter has 1024 bytes, #115 has 1021', run.stdout)


if __name__ == '__main__':
    unittest.main()

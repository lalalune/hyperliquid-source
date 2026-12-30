"""Offline checks of RE-006-node115-transport-4of4-dec24-peer-ip-serializer."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-peer-ip-serializer'


class PeerIpSerializer(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-transport-4of4-dec24-peer-ip-serializer/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/heap/Cargo.toml', 'harness/heap/lib.rs', 'harness/main.rs', 'offline.log', 'records.json', 'results.tsv', 'verify.py'])

    def test_harness_uses_vendored_serde_and_no_registry(self):
        manifest, lock = ((PACKET / 'harness' / name).read_text() for name in ('Cargo.toml', 'Cargo.lock'))
        self.assertNotIn('registry+', lock)
        for crate in ('serde', 'serde_core', 'serde_derive', 'serde_json'):
            path = re.search(rf'^{crate} = {{ path = "([^"]+)"', manifest, re.M)[1]
            self.assertTrue((PACKET / 'harness' / path).resolve().is_relative_to(ROOT / 'src'), crate)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 12)
        self.assertIn('0x5a2ff40: the key is "Ip"', run.stdout)


if __name__ == '__main__':
    unittest.main()

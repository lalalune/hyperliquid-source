"""RE-001-i3925-vaults-user-state-data: four data objects of the user-state readers of node 115."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3925-vaults-user-state-data'
BINARY = ROOT / 'artifacts/node/115/hl-node'


class UserStateData(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-user-state-data/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bin.rs', 'compiled.bin', 'data.py', 'offline.log', 'probe.rs', 'rebuild.sh', 'records.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, 'node 115 binary absent')
    def test_passes_with_controls(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'data.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr[-2000:])
        self.assertIn('CHECK PASS: 4 objects, 96 bytes', run.stdout)
        self.assertIn('CONTROLS PASS', run.stdout)
        self.assertEqual(run.stdout.count(': rejected'), 7)

    @unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, 'node 115 binary absent')
    def test_corrupted_object_is_rejected(self):
        # A copy of the packet at the same depth, with one changed byte and its digest adapted.
        with tempfile.TemporaryDirectory(dir=PACKET.parent) as d:
            for name in ('data.py', 'compiled.bin', 'records.json'):
                shutil.copy(PACKET / name, d)
            data = bytearray((PACKET / 'compiled.bin').read_bytes())
            data[8] ^= 1
            Path(d, 'compiled.bin').write_bytes(data)
            doc = json.loads(Path(d, 'records.json').read_text())
            doc['objects'][0]['sha256'] = hashlib.sha256(data[:16]).hexdigest()
            Path(d, 'records.json').write_text(json.dumps(doc))
            run = subprocess.run([sys.executable, '-B', str(Path(d, 'data.py'))], cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn('0x64200b8: differs from the node', run.stderr)


if __name__ == '__main__':
    unittest.main()

"""RE-002-i3920-p01-half-row-fold-plain: stored-body comparison with node 115, shard check and the manifest."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i3920-p01-half-row-fold-plain'


class HalfRowFoldPlain(unittest.TestCase):
    def test_manifest(self):
        listed = set()
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ')
            listed.add(name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        present = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual(listed | {'MANIFEST.sha256'}, present)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3920-p01-half-row-fold-plain/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'raw_equal.py', 'rebuild.py', 'records.json', 'register.py', 'rust-toolchain.toml', 'src/bin/half_row_plain.rs'])

    def test_records(self):
        data = json.loads((PACKET / 'records.json').read_text())
        starts = sorted(r['start'] for r in data['records'])
        self.assertEqual(starts, [0x294b670, 0x4fce240])
        self.assertEqual(sum(r['end'] - r['start'] for r in data['records']), 1198)
        self.assertEqual(sum(len(r['relocations']) for r in data['records']), 10)

    def test_stored_bodies_equal_node(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'rebuild.py')], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('"windows": 2, "bytes": 1198', run.stdout)

    def test_shard(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'register.py')], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


if __name__ == '__main__':
    unittest.main()

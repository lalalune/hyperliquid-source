"""Replay of RE-012-node115-rw-write-sampling-builder (node 115, issue 3911)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from replaced_rows import ReplacedRows  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-012-node115-rw-write-sampling-builder'


class RwWriteSamplingBuilder(unittest.TestCase):
    def test_replay_and_controls(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'compare.py')], capture_output=True, text=True, check=True)
        self.assertIn('replay 0x567bb70 208 raw 175 outside 168 / 168 controls rejected', run.stdout)

    def test_manifest_and_window(self):
        listed = dict(reversed(line.split('  ', 1)) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines())
        present = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual(set(listed), present - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-rw-write-sampling-builder/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'compare.py', 'lock.rs', 'offline.log', 'profile-opaque.rs', 'profile.rs', 'rebuilt.bin', 'records.json'])
        for path, expected in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / path).read_bytes()).hexdigest(), expected, path)
        # The row on main has its fields filled since; the row of this packet is in its chain of replaced rows.
        shard = json.loads((ROOT / 'research/byte-windows/fp-transport.json').read_text())['windows']
        registry = json.loads((ROOT / 'research/byte-windows.json').read_text())
        chains = [w for w in shard if w['start'] == 0x567bb70]
        self.assertEqual(len(chains), 1)
        rows = [w for w in ReplacedRows(ROOT, registry).chain(chains[0])
                if w['source']['path'].startswith('research/work-items/RE-012-node115-rw-write-sampling-builder/')]
        self.assertEqual([(w['start'], w['end'], w['component']) for w in rows], [(0x567bb70, 0x567bc40, 'transport')])
        body = (PACKET / 'rebuilt.bin').read_bytes()
        self.assertEqual(hashlib.sha256(body).hexdigest(), rows[0]['source']['body_sha256'])


if __name__ == '__main__':
    unittest.main()

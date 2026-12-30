"""Replay of RE-012-node115-profiled-mutex-site-constructors (node 115, issue 3911)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-profiled-mutex-site-constructors'
sys.path.insert(0, str(ROOT / 'tests'))
from replaced_rows import ReplacedRows  # noqa: E402


class ProfiledMutexSiteConstructors(unittest.TestCase):
    def test_replay_and_controls(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'compare.py')], capture_output=True, text=True, check=True)
        self.assertIn('0x5ab20d0 1062 raw 973 fields 28 outside 950 / 950 LSDA ranges 11', run.stdout)
        self.assertIn('0x5ab1ce0 998 raw 909 fields 28 outside 886 / 886 LSDA ranges 11', run.stdout)
        self.assertIn('single-bit, short, long and shifted copies of both bodies rejected', run.stdout)

    def test_manifest_and_windows(self):
        listed = dict(reversed(line.split('  ', 1)) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines())
        present = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual(set(listed), present - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-profiled-mutex-site-constructors/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'compare.py', 'main.rs', 'offline.log', 'profiled_mutex.rs', 'profiled_mutex_direct.rs', 'rebuilt.bin', 'records.json', 'site_name.rs'])
        for path, expected in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / path).read_bytes()).hexdigest(), expected, path)
        shard = json.loads((ROOT / 'research/byte-windows/fp-transport.json').read_text())['windows']
        chain = ReplacedRows(ROOT, json.loads((ROOT / 'research/byte-windows.json').read_text()))
        ours = lambda w: w['source']['path'].startswith('research/work-items/RE-012-node115-profiled-mutex-site-constructors/')
        pinned = [chain.pinned(w, ours) for w in shard if any(map(ours, chain.chain(w, ())))]
        rows = sorted((w['start'], w['end'], w['component']) for w in pinned)
        self.assertEqual(rows, [(0x5ab1ce0, 0x5ab20c6, 'transport'), (0x5ab20d0, 0x5ab24f6, 'transport')])


if __name__ == '__main__':
    unittest.main()

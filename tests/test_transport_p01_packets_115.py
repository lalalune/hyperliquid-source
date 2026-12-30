'''Replay of the packets that use RE-012-node115-state-encoders/engine.py (node 115, issue 3911).'''
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / 'research/work-items'
sys.path.insert(0, str(ROOT / 'tests'))
from replaced_rows import ReplacedRows  # noqa: E402
# packet: (functions compared, bytes), (windows registered, bytes)
PACKETS = {'RE-012-node115-state-encoders': ((35, 20305), (21, 14067)),
           'RE-012-node115-file-mod-time-tracker': ((10, 8180), (5, 3802)),
           'RE-012-node115-timed-decode': ((7, 2070), (7, 2070)),
           'RE-012-node115-greeting-two-pass': ((1, 232), (1, 232)),
           'RE-012-node115-bundle-rmp': ((2, 1180), (2, 1180))}


class TransportP01Packets(unittest.TestCase):
    def test_replay_and_controls(self):
        for name, (compared, _) in PACKETS.items():
            with self.subTest(name):
                run = subprocess.run([sys.executable, '-B', str(ITEMS / name / 'rebuild.py')], capture_output=True, text=True, check=True)
                totals = json.loads(run.stdout.splitlines()[0])
                self.assertEqual((totals['functions'], totals['bytes']), compared)
                self.assertIn('negative controls rejected: 5', run.stdout)

    def test_manifest_and_windows(self):
        shard = json.loads((ROOT / 'research/byte-windows/transport-p01.json').read_text())['windows']
        chain = ReplacedRows(ROOT, json.loads((ROOT / 'research/byte-windows.json').read_text()))
        for name, (_, registered) in PACKETS.items():
            with self.subTest(name):
                packet = ITEMS / name
                listed = dict(reversed(line.split('  ', 1)) for line in (packet / 'MANIFEST.sha256').read_text().splitlines())
                present = {p.relative_to(packet).as_posix() for p in packet.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
                self.assertEqual(set(listed), present - {'MANIFEST.sha256'})
                import pathlib
                self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-state-encoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'engine.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'packet.json', 'rebuild.py', 'records.json', 'types/Cargo.toml', 'types/src/lib.rs'])
                self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-file-mod-time-tracker/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'base/Cargo.toml', 'base/src/boundary.rs', 'base/src/file_mod_time_tracker.rs', 'base/src/l1_map.rs', 'base/src/lib.rs', 'base/src/prealloc.rs', 'base/src/u.rs', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'packet.json', 'rebuild.py', 'records.json'])
                self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-timed-decode/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'harness/src/timed.rs', 'harness/src/typed.rs', 'harness/src/w2.rs', 'offline.log', 'packet.json', 'rebuild.py', 'records.json'])
                self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-greeting-two-pass/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'packet.json', 'rebuild.py', 'records.json'])
                self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-bundle-rmp/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'packet.json', 'rebuild.py', 'records.json', 'types/Cargo.toml', 'types/src/lib.rs'])
                for path, expected in listed.items():
                    self.assertEqual(hashlib.sha256((packet / path).read_bytes()).hexdigest(), expected, path)
                ours = lambda w: w['source']['path'].startswith(f'research/work-items/{name}/')
                rows = [chain.pinned(w, ours) for w in shard if any(map(ours, chain.chain(w)))]
                self.assertEqual((len(rows), sum(w['end'] - w['start'] for w in rows)), registered)


if __name__ == '__main__':
    unittest.main()

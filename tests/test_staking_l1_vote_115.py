"""Replay of RE-001-node115-staking-l1-vote: stored bodies, windows, relocation fields and corruption controls."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-staking-l1-vote'
SHARD = ROOT / 'research/byte-windows/api7-assets-staking-match-1226.json'
ELF = ROOT / 'artifacts/node/115/hl-node'
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
from byte_progress import compare  # noqa: E402
from replaced_rows import unfilled  # noqa: E402


def sha(data):
    return hashlib.sha256(data).hexdigest()


class StakingL1Vote(unittest.TestCase):
    def setUp(self):
        self.records = json.loads((PACKET / 'census.json').read_text())['records']
        self.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_manifest(self):
        names = set()
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(sha((PACKET / name).read_bytes()), digest, name)
            names.add(name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual(names, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-staking-l1-vote/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/action.rs', 'harness/src/jem.rs', 'harness/src/l1_entry.rs', 'harness/src/l1_map.rs', 'harness/src/main.rs', 'harness/src/signatures.rs', 'harness/src/staking.rs', 'harness/src/tracker.rs', 'offline.log', 'verify.py'])

    def test_windows_name_the_records(self):
        windows = {w['start']: w for w in map(unfilled, json.loads(SHARD.read_text())['windows']) if str(PACKET.relative_to(ROOT)) in w['evidence']}
        self.assertEqual(set(windows), {r['start'] for r in self.records})
        for i, r in enumerate(self.records):
            w = windows[r['start']]
            size = r['end'] - r['start']
            self.assertNotIn('comparison_mode', w)
            self.assertEqual((w['end'], w['source']['offset'], w['source']['length']), (r['end'], r['source_offset'], size))
            self.assertEqual(w['source']['body_sha256'], sha(self.bodies[r['source_offset']:][:size]))
            self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
            self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual({k: v for k, v in w['unwind'].items() if k != 'evidence'}, r['unwind'])

    @unittest.skipUnless(ELF.exists(), 'node #115 is not present')
    def test_bodies_and_corruption_controls(self):
        elf = ELF.read_bytes()
        table = int.from_bytes(elf[32:40], 'little')
        segments = [[int.from_bytes(elf[table + 56 * i + k:][:8], 'little') for k in (8, 16, 32)]
                    for i in range(int.from_bytes(elf[56:58], 'little')) if elf[table + 56 * i:][:4] == b'\1\0\0\0']
        for r in self.records:
            size = r['end'] - r['start']
            off = next(o + r['start'] - va for o, va, n in segments if va <= r['start'] < va + n)
            target, body = elf[off:off + size], self.bodies[r['source_offset']:][:size]
            self.assertEqual(sha(target), r['target_body_sha256'])
            got = compare(body, target, r['relocations'])
            self.assertTrue(got['relocation_qualified'])
            self.assertEqual(got['raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            fields = {x['offset'] + i for x in r['relocations'] for i in range(4)}
            for at in [i for i in range(size) if i not in fields][::7]:
                bad = bytearray(body)
                bad[at] ^= 1
                self.assertFalse(compare(bytes(bad), target, r['relocations'])['relocation_qualified'], at)
            self.assertFalse(compare(body, target, r['relocations'][1:])['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()

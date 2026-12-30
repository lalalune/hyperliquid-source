"""Seven #115 sequence-map visitor FDEs near the action-wire inventory boundary."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-005-i3912-4ed'
NODE = ROOT / 'artifacts/node/115/hl-node'
EXPECTED = {
    # start: bytes, direct equality, fixed, ELF relocations, insertion, consumer
    0x4ed74f0: (910, 827, 824, 20, 0x4ef04f0, 'l1-shared'),
    0x4ed87c0: (1413, 1311, 1307, 25, 0x4eee730, 'exchange'),
    0x4ed9090: (673, 604, 601, 18, 0x4eeed90, 'orderbook'),
    0x4edcf20: (693, 624, 621, 18, 0x4ef3170, 'exchange'),
    0x4ee08d0: (988, 900, 894, 22, 0x4ef04f0, 'l1-shared'),
    0x4ee1950: (1186, 1097, 1092, 22, 0x4eea060, 'orderbook'),
    0x4ee2410: (1127, 1034, 1029, 23, 0x4ef16f0, 'fees'),
}


class TestActionWire4ed115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-4ed/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'offline.log', 'prepare.py', 'records.json', 'verify.py'])
        for line in (HERE / 'MANIFEST.sha256').read_text().splitlines():
            expected, file = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((HERE / file).read_bytes()).hexdigest(), expected, file)

    def test_object_slices_and_roles(self):
        rows = json.loads((HERE / 'records.json').read_bytes())['records']
        original = (HERE / 'bodies.bin').read_bytes()
        self.assertEqual([r['start'] for r in rows], list(EXPECTED))
        cursor = 0
        changes = []
        for row in rows:
            va = row['start']
            n, raw, fixed, count, insert, owner = EXPECTED[va]
            self.assertEqual(row['end'], va + n)
            self.assertEqual(row['source_offset'], cursor)
            code = original[cursor:cursor + n]
            cursor += n
            self.assertEqual(hashlib.sha256(code).hexdigest(), row['source_body_sha256'])
            self.assertEqual(row['consumer'], owner)
            self.assertEqual(row['unwind']['range'], n)
            self.assertTrue(row['unwind']['sites'])
            self.assertEqual(row['comparison']['raw_equal_bytes'], raw)
            self.assertEqual(row['comparison']['equal_non_relocation_bytes'], fixed)
            fields = row['relocations']
            self.assertEqual(len(fields), count)
            self.assertEqual([r['destination'] for r in fields if 'insert_full' in r['symbol']], [insert])
            for field in fields:
                x = field['offset']
                self.assertEqual(code[x:x + 4], bytes(4))
                self.assertEqual(field['width'], 4)
            for site in row['checks']['tls']:
                x = site['offset']
                self.assertEqual(code[x - 3:x + 4].hex(), site['original'])
                changes.append(len(site['preceding_differences']))
            self.assertEqual(row['support'][hex(insert)]['status'], 'length gap')
        self.assertEqual((cursor, len(original), len(changes), sum(changes)), (6990, 6990, 10, 24))

    @unittest.skipUnless(NODE.is_file(), 'node #115 artifact is not available')
    def test_pinned_target_and_corruption_controls(self):
        replay = subprocess.run([sys.executable, '-B', str(HERE / 'verify.py')], cwd=ROOT,
                                capture_output=True, text=True)
        self.assertEqual(replay.returncode, 0, replay.stderr)
        self.assertTrue((HERE / 'offline.log').read_text().endswith(replay.stdout))
        self.assertEqual(replay.stdout.count('CFI and LSDA agree'), 7)


if __name__ == '__main__':
    unittest.main()

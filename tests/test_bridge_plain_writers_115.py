"""Twelve bridge writers compiled with unedited rmp and rmp-serde (issue #3917)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-i3917-bridge-plain-writers'
FIELDS = PACKET.with_name(PACKET.name + '-relocations-final')


class PlainWriters(unittest.TestCase):
    def test_replay(self):
        """The check without a build, which also runs its corruption controls, gives the committed log."""
        got = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True).stdout
        self.assertEqual(got, (PACKET / 'offline.log').read_text())

    def test_fields(self):
        subprocess.run([sys.executable, '-B', str(FIELDS / 'rebuild.py'), '--check'], cwd=ROOT, stdout=subprocess.DEVNULL, check=True)

    def test_libraries(self):
        self.assertNotIn('registry+', (PACKET / 'probe/Cargo.lock').read_text())
        rows = (PACKET / 'vendored.txt').read_text().splitlines()
        self.assertEqual(len(rows), 19)
        self.assertTrue(all(row.endswith(' [] []') for row in rows))
        self.assertTrue({'rmp-0.8.15', 'rmp-serde-1.3.0'} <= {row.split()[0] for row in rows})

    def test_manifests(self):
        expected = {PACKET: {'README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/base/Cargo.toml', 'probe/base/src/l1_map.rs', 'probe/base/src/lib.rs', 'probe/lib.rs', 'probe/main.rs', 'records.json', 'vendored.txt', 'verify.py'}, FIELDS: {'README.md', 'comparison.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'rows.txt', 'witnesses.json'}}
        for packet in (PACKET, FIELDS):
            self.assertEqual({line.split(None, 1)[1].strip().lstrip('*') for line in (packet / 'MANIFEST.sha256').read_text().splitlines() if line.strip()}, expected[packet])
            for line in (packet / 'MANIFEST.sha256').read_text().splitlines():
                digest, path = line.split('  ', 1)
                self.assertEqual(hashlib.sha256((packet / path).read_bytes()).hexdigest(), digest, path)

    def test_rows_keep_the_older_body(self):
        starts = {r['start'] for r in json.loads((PACKET / 'records.json').read_text())['records']}
        rows = [w for name in ('fp-bridge', 'exact-copies-differing-callees')
                for w in json.loads((ROOT / f'research/byte-windows/{name}.json').read_text())['windows'] if w['start'] in starts]
        self.assertEqual({w['start'] for w in rows}, starts)
        for w in rows:
            self.assertTrue(w['source']['path'].startswith(FIELDS.relative_to(ROOT).as_posix()))
            self.assertEqual(w['source']['body_sha256'], w['target_body_sha256'])
            self.assertEqual(w['prior_candidate']['target_body_sha256'], w['target_body_sha256'])


if __name__ == '__main__':
    unittest.main()

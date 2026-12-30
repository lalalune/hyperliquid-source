"""Offline checks of RE-012-i3911-transport-plain-release-bodies: eighteen transport bodies from their plain builds."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = 'RE-012-i3911-transport-plain-release-bodies'
PACKET = ROOT / 'research/work-items' / NAME
sha = lambda b: hashlib.sha256(b).hexdigest()


class TransportPlainReleaseBodies(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(sha((PACKET / name).read_bytes()), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-transport-plain-release-bodies/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.py', 'cases.json', 'compiled/channels.json', 'compiled/greeting.json', 'compiled/peer.json', 'compiled/polls.json', 'offline.log', 'placed.bin', 'records.json', 'register.py', 'rows.json', 'verify.py'])

    def test_the_four_harnesses_are_used_as_they_are(self):
        text = (PACKET / 'build.py').read_text()
        self.assertNotRegex(text, r'llvm-args|passes|RUSTFLAGS|RUSTC_BOOTSTRAP')
        for name in ('lz4-release', 'peer-ip-serializer', 'greeting-decoder', 'channel-constructors'):
            self.assertIn(f"'{name}'", text)
            self.assertTrue((PACKET.parent / f'RE-006-node115-transport-4of4-dec24-{name}/verify.py').is_file())

    def test_rows_name_the_placed_bodies(self):
        placed = (PACKET / 'placed.bin').read_bytes()
        records = {r['address']: r for r in json.loads((PACKET / 'records.json').read_text())['functions']}
        wanted = json.loads((PACKET / 'rows.json').read_text())
        self.assertEqual(sum(map(len, wanted.values())), len(records))
        for shard, rows in wanted.items():
            windows = {w['start']: w for w in json.loads((ROOT / 'research/byte-windows' / shard).read_text())['windows']}
            for address in rows:
                r, w = records[address], windows[int(address, 16)]
                body = placed[r['offset']:r['offset'] + r['size']]
                self.assertEqual(w['source']['path'], f'research/work-items/{NAME}/placed.bin')
                self.assertEqual((w['source']['offset'], w['source']['length'], w['end'] - w['start']), (r['offset'], r['size'], r['size']))
                self.assertEqual({sha(body), w['source']['body_sha256']}, {w['target_body_sha256']})
                self.assertNotIn('flags -', w['label'] + w['source_kind'])
                self.assertEqual(w['prior_candidate']['target_body_sha256'], w['target_body_sha256'])

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_damaged_inputs_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--check', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('18 functions, 19477 bytes equal #115 after placement', run.stdout)
        self.assertIn('corrupted inputs rejected', run.stdout)


if __name__ == '__main__':
    unittest.main()

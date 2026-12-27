"""RE-001-i3928-staking-relro: .data.rel.ro sections at PC32 references of staking packet builds."""
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3928-staking-relro'
NODE = ROOT / 'artifacts/node/115/hl-node'


def load():
    spec = importlib.util.spec_from_file_location('staking_relro_115', PACKET / 'relro.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class StakingRelro115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3928-staking-relro/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'records.json', 'relro.bin', 'relro.py', 'withdrawn.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name.strip()).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(NODE.exists(), 'node #115 artifact not present')
    def test_sections_against_node(self):
        rows, size = load().verify()
        self.assertEqual((rows, size), (119, 3056))

    def test_registry_rows(self):
        index = json.loads((ROOT / 'research/data-windows.json').read_text())
        doc = json.loads((PACKET / 'records.json').read_text())
        shards = [p for p in index['shards'] if p.endswith('-staking-relro.json')]
        rows = [w for p in shards for w in json.loads((ROOT / p).read_text())['data_windows']]
        # Another packet may have registered the same extent first; every section is still registered exactly once.
        extents = [(w['address'], w['size']) for p in index['shards']
                   for w in json.loads((ROOT / p).read_text()).get('data_windows', [])] + [
                       (w['address'], w['size']) for w in index.get('data_windows', [])]
        wanted = {(int(s['va'], 16), s['size']) for s in doc['sections']}
        self.assertEqual(len(wanted), len(doc['sections']))
        count = collections.Counter(extents)
        self.assertEqual([e for e in wanted if count[e] != 1], [])
        self.assertLessEqual({(w['address'], w['size']) for w in rows}, wanted)
        for row in rows:
            self.assertTrue(row['id'].startswith('node115-staking-relro-'))
            self.assertEqual(row['evidence'], 'research/work-items/RE-001-i3928-staking-relro/records.json')
            tail = '-staking-relro.json'
            owner = ('dep-' + row['dependency'] + '-' + row['component']) if row.get('dependency') else 'fp-' + row['component']
            self.assertIn('research/data-windows/' + owner + tail, shards)
        self.assertLessEqual(sum(1 for r in rows if r['component'] == 'staking'), doc['metrics']['components']['staking'])
        for section in doc['sections']:
            self.assertLess(8 * len(section['slots']), section['size'])


if __name__ == '__main__':
    unittest.main()

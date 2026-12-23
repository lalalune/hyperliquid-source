"""RE-001-i3925-vaults-relro: .data.rel.ro sections at PC32 references of vaults harness builds."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3925-vaults-relro'
NODE = ROOT / 'artifacts/node/115/hl-node'


def load():
    spec = importlib.util.spec_from_file_location('vaults_relro_115', PACKET / 'relro.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class VaultsRelro115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name.strip()).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(NODE.exists(), 'node #115 artifact not present')
    def test_sections_against_node(self):
        rows, size = load().verify()
        self.assertEqual((rows, size), (6111, 192880))

    def test_registry_rows(self):
        index = json.loads((ROOT / 'research/data-windows.json').read_text())
        doc = json.loads((PACKET / 'records.json').read_text())
        shards = [p for p in index['shards'] if p.endswith('-vaults-relro.json')]
        rows = [w for p in shards for w in json.loads((ROOT / p).read_text())['data_windows']]
        self.assertEqual(len(rows), len(doc['sections']))
        for row in rows:
            self.assertTrue(row['id'].startswith('node115-vaults-relro-'))
            self.assertEqual(row['evidence'], 'research/work-items/RE-001-i3925-vaults-relro/records.json')
            tail = '-vaults-relro.json'
            owner = ('dep-' + row['dependency'] + '-' + row['component']) if row.get('dependency') else 'fp-' + row['component']
            self.assertIn('research/data-windows/' + owner + tail, shards)
        self.assertEqual(doc['metrics']['components']['vaults'], sum(1 for r in rows if r['component'] == 'vaults'))
        for section in doc['sections']:
            self.assertLess(8 * len(section['slots']), section['size'])


if __name__ == '__main__':
    unittest.main()

"""RE-009 #3923, lower ABCI root pair visitor and descriptor checks."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-abci-low-root-pair'
spec = importlib.util.spec_from_file_location('root_pair', PACKET / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class RootPair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.leaf.Image(v.leaf.TARGET.read_bytes(), target=True)
        cls.row, = json.loads((PACKET / 'records.json').read_bytes())['records']

    def test_descriptor_and_retargeted_visitor(self):
        self.assertEqual(self.row['path'], v.path(self.node))
        slot = self.row['path']['descriptor'] + 24
        old = self.node.dynamic[slot]
        try:
            # Redirect to the 32-byte writer, dropping the second half.
            self.node.dynamic[slot] = (8, 0x141b7c0)
            with self.assertRaisesRegex(ValueError, 'visit slot'):
                v.path(self.node)
        finally:
            self.node.dynamic[slot] = old

    def test_complete_relocation_mask(self):
        r = self.row
        node = self.node
        self.assertEqual(v.leaf.sha(node.data), v.leaf.SHA)
        self.assertEqual(node.fdes[v.START, v.START+252], r['target_fde'])
        target = node.read(v.START, 252)
        source = (PACKET / 'bodies.bin').read_bytes()
        self.assertEqual(len(source), len(target))
        self.assertEqual(v.leaf.sha(source), r['source_body_sha256'])
        self.assertEqual(v.leaf.sha(target), r['target_body_sha256'])
        for va, body, key in [(v.START, target, 'target'), (r['source_va'], source, 'compiled')]:
            self.assertEqual(v.leaf.fields(va, body),
                             {f['offset']: (f['kind'], f[key]) for f in r['relocations']})
        mask = {p for f in r['relocations'] for p in range(f['offset'], f['offset']+4)}
        self.assertEqual(len(mask), 32)
        self.assertTrue(all(source[i] == target[i] for i in range(252) if i not in mask))
        self.assertFalse(mask.intersection(range(152)))  # Input copy and branch have no masks.


    def test_registration(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-abci.json').read_bytes())
        live, = [w for w in shard['windows'] if w['start'] == v.START]
        self.assertEqual(live['end'], v.START + v.SIZE)
        self.assertEqual(live['target_body_sha256'], self.row['target_body_sha256'])
        want_ev = str(PACKET.relative_to(ROOT) / 'records.json')
        row = live
        while row['evidence'] != want_ev and 'prior_candidate' in row:
            row = row['prior_candidate']
        self.assertEqual(row['source']['body_sha256'], self.row['source_body_sha256'])
        self.assertEqual(row['evidence'], want_ev)
        self.assertEqual(row['relocations']['pointer'], ['records', 0, 'relocations'])


if __name__ == '__main__':
    unittest.main()

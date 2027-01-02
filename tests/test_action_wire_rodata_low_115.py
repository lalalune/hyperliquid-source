import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-action-wire-rodata-low'
SHARD = ROOT / 'research/data-windows/action-wire-rodata-low.json'
BINARY = ROOT / 'artifacts/node/115/hl-node'


def load():
    spec = importlib.util.spec_from_file_location('aw_rodata_low_verify', PACKET / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ActionWireRodataLow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load()
        cls.doc = json.loads((PACKET / 'objects.json').read_text(encoding='utf-8'))
        cls.raw = (PACKET / 'compiled.bin').read_bytes()
        cls.shard = json.loads(SHARD.read_text(encoding='utf-8'))['data_windows']

    def test_shard_rows_follow_from_the_records(self):
        linked = (PACKET / 'linked.bin').read_bytes()
        starts = [int(o['start'], 16) + lo for o in self.doc['objects'] for lo, _ in o['windows']]
        self.assertEqual([r['address'] for r in self.shard], starts)
        self.assertEqual(sum(r['size'] for r in self.shard), len(linked))
        for row in self.shard:
            s = row['source']
            self.assertEqual(hashlib.sha256(linked[s['offset']:s['offset'] + s['length']]).hexdigest(), row['target_body_sha256'])
        self.assertEqual(sum(o['size'] for o in self.doc['objects']), len(self.raw))

    def test_every_object_has_a_compiled_relocation(self):
        for o in self.doc['objects']:
            self.assertTrue(o['users'], o['start'])
            for va, offset, addend, _ in o['users']:
                self.assertIn([offset, 2, addend], self.doc['owners'][va]['fields'])

    def test_steps_name_every_build(self):
        steps = {line.split('\t')[0] for line in (PACKET / 'steps.tsv').read_text(encoding='utf-8').splitlines()}
        self.assertEqual({o['step'] for o in self.doc['owners'].values()}, steps)

    @unittest.skipUnless(BINARY.exists(), 'node 115 binary not present')
    def test_target_and_corruptions(self):
        v = self.v
        node = v.Node()
        windows = {int(va, 16): int(va, 16) + o['size'] for va, o in self.doc['owners'].items()}
        rows, _, _ = v.check(node, self.doc, self.raw, windows)
        self.assertEqual([(a, len(b)) for a, b, _ in rows], [(r['address'], r['size']) for r in self.shard])
        objects = self.doc['objects']
        text = next(i for i, o in enumerate(objects) if o['kind'] == 'string')
        table = next(i for i, o in enumerate(objects) if o['cells'])
        at = sum(o['size'] for o in objects[:text])
        with self.assertRaises(ValueError):   # one changed byte
            v.check(node, self.doc, self.raw[:at] + bytes([self.raw[at] ^ 1]) + self.raw[at + 1:], windows)

        def refused(change):
            doc = copy.deepcopy(self.doc)
            change(doc)
            with self.assertRaises(ValueError):
                v.check(node, doc, self.raw, windows)
        refused(lambda d: d['objects'][text].update(start=hex(int(objects[text]['start'], 16) + 1)))
        refused(lambda d: d['objects'][text]['users'][0].__setitem__(1, objects[text]['users'][0][1] + 1))
        refused(lambda d: d['objects'][table]['cells'][0].__setitem__(1, objects[table]['cells'][0][1] + 1))
        refused(lambda d: d['owners'][objects[text]['users'][0][0]].update(masked_sha256='0' * 64))
        short = dict(windows)
        short[next(iter(short))] += 1
        with self.assertRaises(ValueError):   # a function that is not registered with this extent
            v.check(node, self.doc, self.raw, short)


if __name__ == '__main__':
    unittest.main()

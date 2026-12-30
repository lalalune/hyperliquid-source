"""RE-004 #3913: data objects read by fees code of node #115, taken from compiled objects."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3913-fees-data-objects'
NODE = ROOT / 'artifacts/node/115/hl-node'


def load():
    spec = importlib.util.spec_from_file_location('fees_objects115', PACKET / 'objects115.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FeesDataObjects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / 'records.json').read_text())['records']
        cls.blob = (PACKET / 'data.bin').read_bytes()

    def body(self, r):
        return self.blob[r['offset']:r['offset'] + r['size']]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-data-objects/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'builds.py', 'data.bin', 'linux.toml', 'objects115.py', 'offline.log', 'records.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_tile_the_payload_without_overlap(self):
        at = last = 0
        for r in self.records:
            self.assertEqual(r['offset'], at)
            self.assertGreaterEqual(int(r['address'], 16), last)
            self.assertEqual(hashlib.sha256(self.body(r)).hexdigest(), r['sha256'])
            at, last = at + r['size'], int(r['address'], 16) + r['size']
        self.assertEqual(at, len(self.blob))

    def test_shard_follows_the_records(self):
        objects = load()
        shard = json.loads((ROOT / objects.SHARD).read_text())['data_windows']
        self.assertEqual(shard, objects.rows())
        # one text is placed by the pointer of a registered string slice, every other object by a matched function
        self.assertEqual([r['address'] for r in self.records if not r['placed_by']], ['0x5d2c93'])

    @unittest.skipUnless(NODE.exists(), 'node #115 is not present')
    def test_node_confirms_each_record_and_refuses_changes(self):
        objects = load()
        image = objects.Image()
        for r in self.records:
            data = self.body(r)
            self.assertEqual(objects.problems(image, r, data), [], r['address'])
            self.assertTrue(objects.problems(image, r, bytes([data[0] ^ 1]) + data[1:]), r['address'])
            self.assertTrue(objects.problems(image, r, data[:-1] + bytes([data[-1] ^ 0x80])), r['address'])
            self.assertTrue(objects.problems(image, dict(r, address=hex(int(r['address'], 16) + 1)), data), r['address'])
            for i, slot in enumerate(r['relocations']):
                wrong = [dict(x, addend=x['addend'] + 8) if k == i else x for k, x in enumerate(r['relocations'])]
                self.assertTrue(objects.problems(image, dict(r, relocations=wrong), data), r['address'])


if __name__ == '__main__':
    unittest.main()

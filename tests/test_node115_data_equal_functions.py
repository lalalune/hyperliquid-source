"""RE-002-node115-data-equal-functions: the registered windows still equal node #115, and the controls fail."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from replaced_rows import ReplacedRows
PACKET = ROOT / 'research/work-items/RE-002-node115-data-equal-functions'
SHARD = ROOT / 'research/byte-windows/data-equal-functions.json'
saved_path, saved_scan = list(sys.path), sys.modules.pop('scan', None)
try:
    spec = importlib.util.spec_from_file_location('data_equal_register', PACKET / 'register.py')
    register = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(register)
finally:
    # the plain module name scan must not leak into other packets' tests
    sys.path[:] = saved_path
    sys.modules.pop('scan', None)
    if saved_scan is not None:
        sys.modules['scan'] = saved_scan


class DataEqualFunctions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.shard = json.loads(SHARD.read_text(encoding='utf-8'))['windows']

    def test_verify(self):
        register.verify()
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total'], self.doc['raw_equal_bytes']), (21, 9820, 9558))
        self.assertEqual(self.doc['target_sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')

    def test_shard_matches_packet(self):
        self.assertEqual(len(self.shard), len(self.doc['windows']))
        index = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))
        rows = ReplacedRows(ROOT, index)
        for i, (row, w) in enumerate(zip(self.shard, self.doc['windows'])):
            self.assertEqual(row['id'], f"data-equal-{w['start']:x}")
            self.assertEqual((row['start'], row['end'], row['component'], row.get('dependency')),
                             (w['start'], w['end'], w['component'], w['dependency']))
            # a later packet may have replaced the row with a better body
            old = rows.pinned(row, lambda r: r['source']['body_sha256'] == w['body_sha256'])
            self.assertEqual(old['relocations']['pointer'], ['windows', i, 'relocations'])
        self.assertIn('research/byte-windows/data-equal-functions.json', index['shards'])

    def test_listed_and_skipped(self):
        listed = (ROOT / 'research/work-items/RE-002-node115-data-objects/unregistered.tsv').read_text(encoding='utf-8').splitlines()[1:]
        self.assertEqual(len(listed), 570)
        done = {int(x, 16) for v in self.doc['skipped_addresses'].values() for x in v} | {w['start'] for w in self.doc['windows']}
        self.assertEqual(done, {int(line.split('\t')[0], 16) for line in listed})

    def test_controls(self):
        node = register.scan.Node()
        w = max(self.doc['windows'], key=lambda w: w['end'] - w['start'])
        body = (PACKET / 'bodies.bin').read_bytes()[w['offset']:w['offset'] + w['end'] - w['start']]
        target = node.read(w['start'], len(body))
        self.assertTrue(register.byte_progress.compare(body, target, w['relocations'])['relocation_qualified'])
        # a dropped relocation, a moved window and a changed body byte all fail
        self.assertFalse(register.byte_progress.compare(body, target, w['relocations'][1:])['relocation_qualified'])
        self.assertFalse(register.byte_progress.compare(body, node.read(w['start'] + 1, len(body)), w['relocations'])['relocation_qualified'])
        self.assertFalse(register.byte_progress.compare(bytes([body[0] ^ 1]) + body[1:], target, w['relocations'])['relocation_qualified'])
        self.assertEqual(register.crate_of('_ZN10alloy_eips7eip484416fake_exponential17hfa93ea3eb85b1abcE'), 'alloy-eips')
        self.assertIsNone(register.crate_of('_ZN10alloy_eipz7eip484416fake_exponential17hfa93ea3eb85b1abcE'))


if __name__ == '__main__':
    unittest.main()

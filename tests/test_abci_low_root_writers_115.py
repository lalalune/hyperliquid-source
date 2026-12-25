"""Static controls for RE-009-node115-abci-low-root-writers, issue #3923."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-abci-low-root-writers'
spec = importlib.util.spec_from_file_location('root_writers', PACKET / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class RootWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet = json.loads((PACKET / 'records.json').read_bytes())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.node = v.Image(v.TARGET.read_bytes(), target=True)

    def test_replay_rejects_rebinding_and_non_relocation_change(self):
        v.replay(PACKET, self.packet, self.bodies, self.node, False)
        changed = copy.deepcopy(self.packet)
        changed['records'][0]['relocations'][0]['target_destination'] += 1
        with self.assertRaisesRegex(ValueError, 'changed edge'):
            v.replay(PACKET, changed, self.bodies, self.node, False)
        incorrect = bytes([self.bodies[0] ^ 1]) + self.bodies[1:]
        with self.assertRaisesRegex(ValueError, 'non-relocation'):
            v.replay(PACKET, self.packet, incorrect, self.node, False)

    def test_scoped_windows(self):
        self.assertEqual(v.sha(self.node.data), v.SHA)
        self.assertEqual(v.sha(self.bodies), self.packet['bodies_sha256'])
        shard = json.loads((ROOT / 'research/byte-windows/fp-abci.json').read_bytes())
        pkt_bin = str((PACKET / 'bodies.bin').relative_to(ROOT))
        windows = {}
        for w in shard['windows']:
            cur = w
            while cur and cur.get('source', {}).get('path') != pkt_bin:
                cur = cur.get('prior_candidate')
            if cur:
                self.assertEqual((w['start'], w['end'], w['target_body_sha256']),
                                 (cur['start'], cur['end'], cur['target_body_sha256']))
                windows[cur['start']] = cur
        self.assertEqual(len(windows), 19)
        self.assertNotIn(v.COLD, windows)
        for i, row in enumerate(self.packet['records']):
            va = row['start']
            self.assertLess(va, 0x3d6b420)
            self.assertEqual(windows[va]['end'], row['end'])
            self.assertEqual(windows[va]['source']['offset'], row['source_offset'])
            self.assertEqual(windows[va]['relocations']['pointer'], ['records', i, 'relocations'])

    def test_complete_fields_and_destinations(self):
        twins = {}
        for row in self.packet['records'] + [self.packet['supporting_fallback']]:
            start, end = row['start'], row['end']
            off = row['source_offset']
            target = self.node.read(start, end-start)
            source = self.bodies[off:off+end-start]
            self.assertEqual(self.node.fdes[start, end], row['target_fde'])
            self.assertEqual(v.sha(source), row['source_body_sha256'])
            self.assertEqual(v.sha(target), row['target_body_sha256'])
            fields = row['relocations']
            self.assertEqual(twins.setdefault(source, fields), fields)
            self.assertEqual(v.fields(start, target),
                             {r['offset']: (r['kind'], r['target']) for r in fields})
            self.assertEqual(v.fields(row['source_va'], source),
                             {r['offset']: (r['kind'], r['compiled']) for r in fields})
            mask = set()
            for r in fields:
                if r['kind'] == 9:
                    self.assertEqual(self.node.dynamic[r['target']][1], r['target_destination'])
                mask.update(range(r['offset'], r['offset']+4))
            diff = [i for i in range(len(target)) if target[i] != source[i]]
            self.assertEqual(diff, row['raw_difference_offsets'])
            self.assertTrue(set(diff) <= mask)
            self.assertEqual(len(source)-len(mask), row['unmasked'])

    def test_reject_masked_redirects_and_format_corruption(self):
        row = next(r for r in self.packet['records'] if r['role'] == 'name')
        addr = row['start']
        raw = bytearray(self.node.read(addr, 35))
        self.assertEqual(v.fields(addr, raw), {24: (4, 0x141a8c0)})
        raw[24] ^= 1
        self.assertNotEqual(v.fields(addr, raw)[24], (4, 0x141a8c0))
        literal = (2, 0x44a79d)
        with self.assertRaisesRegex(ValueError, 'format literal'):
            v.bind(self.node, self.node, (2, -4, 0x44a79e, ''), (2, 0x44a79e), literal)
        with self.assertRaisesRegex(ValueError, 'relocation kind'):
            v.bind(self.node, self.node, (9, -4, 0, ''), literal, literal)


if __name__ == '__main__':
    unittest.main()

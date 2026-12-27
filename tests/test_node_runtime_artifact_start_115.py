"""#3927. Guard the #115 startup comparison and its original cold-block order."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path('research/work-items/RE-012-i3927-artifact-start')
spec = importlib.util.spec_from_file_location('artifact_start', PACKET / 'verify.py')
start = importlib.util.module_from_spec(spec)
spec.loader.exec_module(start)


class ArtifactStartup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = start.U.load_target()
        cls.doc = json.loads((PACKET / 'records.json').read_bytes())
        cls.body = (PACKET / 'body.bin').read_bytes()
        cls.node = cls.image.body(start.START, start.SIZE)

    def test_complete_frame_and_placements(self):
        self.assertEqual(self.image.fdes[start.START]['end'], 0x4ec79f7)
        self.assertEqual(len(self.doc['frame']['sites']), 25)
        self.assertEqual(start.check(self.image, self.doc, self.body), (PACKET / 'placed.bin').read_bytes())
        diff = [i for i, b in enumerate(self.body) if b != self.node[i]]
        self.assertEqual(self.doc['raw_differences'], diff)
        self.assertEqual(len(diff), 282)
        bindings = json.loads((PACKET / 'bindings.json').read_bytes())
        self.assertEqual(len(bindings), 50)
        self.assertEqual({f['symbol'] for f in self.doc['fields']}, set(bindings))
        for field in self.doc['fields']:
            off = field['offset']
            delta = int.from_bytes(self.node[off:off+4], 'little', signed=True)
            address = start.START + off + 4 + delta
            binding = bindings[field['symbol']]
            self.assertEqual(hex(address), binding['address'])
            if 'points_to' in binding:
                self.assertEqual(self.image.slots[address], binding['points_to'])

    def test_cache_and_updater(self):
        fields = {int(f['address'], 16): f for f in self.doc['fields']}
        self.assertEqual(fields[0x649dbf8]['string'], 'node_artifact_2')
        self.assertEqual(fields[0x649dca0]['string'], 'node-artifact-2')
        self.assertEqual(fields[0x649dc38]['updater'], self.image.slots[0x649dc50])
        self.assertEqual(fields[0x649dc38]['drop'], self.image.slots[0x649dc38])
        for addr, expected in start.LOCATIONS.items():
            self.assertEqual(tuple(fields[addr]['location']), expected)
            self.assertEqual(fields[addr]['pointer'], self.image.slots[addr])

    def test_compile_without_hint(self):
        plain = (PACKET / 'plain.bin').read_bytes()
        old = self.doc['before_profile']
        self.assertEqual(len(plain), start.SIZE)
        used = {i for f in old['fields'] for i in range(f['offset'], f['offset']+4)}
        diff = [i for i, b in enumerate(plain) if b != self.node[i] and i not in used]
        self.assertEqual(diff, old['fixed_differences'])
        self.assertEqual((len(diff), diff[0]), (72, 0x90))
        with self.assertRaisesRegex(ValueError, 'placed bytes'):
            start.check(self.image, dict(self.doc, fields=old['fields']), plain)

    def test_corruption_controls(self):
        doc = deepcopy(self.doc)
        doc['frame']['sites'][1][2] += 1
        with self.assertRaisesRegex(ValueError, 'unwind'):
            start.check(self.image, doc, self.body)
        doc = deepcopy(self.doc)
        table, = [f for f in doc['fields'] if 'updater' in f]
        table['address'] = '0x649dc50'
        with self.assertRaisesRegex(ValueError, 'placed bytes'):
            start.check(self.image, doc, self.body)
        for offset in (0, 0x90, 0x97, 0x436, 0x687, 0x699, start.SIZE-1):
            bad = bytearray(self.body)
            bad[offset] ^= 1
            with self.subTest(offset=hex(offset)), self.assertRaises(ValueError):
                start.check(self.image, self.doc, bad)
        with self.assertRaisesRegex(ValueError, 'body or field count'):
            start.check(self.image, self.doc, self.body[:-1])

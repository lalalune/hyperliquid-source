"""#3927. Exercise both the placed and the rejected step sampler on node #115."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path('research/work-items/RE-012-i3927-step-sampler')
spec = importlib.util.spec_from_file_location('step_sampler', PACKET / 'verify.py')
step = importlib.util.module_from_spec(spec)
spec.loader.exec_module(step)


class StepSampler(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = step.U.load_target()
        cls.doc = json.loads((PACKET / 'records.json').read_bytes())
        cls.body = (PACKET / 'body.bin').read_bytes()
        cls.node = cls.image.body(step.START, step.SIZE)

    def test_complete_fde_and_raw_comparison(self):
        self.assertEqual(self.image.fdes[step.START]['end'], 0x5b2aa61)
        self.assertEqual(step.check(self.image, self.doc, self.body), (PACKET / 'placed.bin').read_bytes())
        raw = [i for i, b in enumerate(self.body) if b != self.node[i]]
        self.assertEqual(self.doc['raw_differences'], raw)
        self.assertEqual(len(raw), 104)
        bindings = json.loads((PACKET / 'bindings.json').read_bytes())
        self.assertEqual({f['symbol'] for f in self.doc['fields']}, set(bindings))
        for field in self.doc['fields']:
            off = field['offset']
            actual = int.from_bytes(self.node[off:off+4], 'little', signed=True)
            destination = step.START + off + 4 + actual
            binding = bindings[field['symbol']]
            self.assertEqual(hex(destination), binding['address'])
            if 'points_to' in binding:
                self.assertEqual(self.image.slots[destination], binding['points_to'])

    def test_unscheduled_body_is_unequal_despite_matching_size(self):
        plain = (PACKET / 'plain.bin').read_bytes()
        old = self.doc['before_scheduling']
        self.assertEqual(len(plain), step.SIZE)
        used = {i for f in old['fields'] for i in range(f['offset'], f['offset']+4)}
        diff = [i for i, b in enumerate(plain) if b != self.node[i] and i not in used]
        self.assertEqual(diff, old['fixed_differences'])
        self.assertEqual((len(diff), diff[0]), (250, 0x68d))
        with self.assertRaisesRegex(ValueError, 'placed bytes'):
            step.check(self.image, dict(self.doc, fields=old['fields']), plain)

    def test_wrong_location_and_unwind(self):
        doc = deepcopy(self.doc)
        loc, = [x for x in doc['fields'] if 'path' in x]
        self.assertEqual((loc['path'], loc['line'], loc['column']), (step.PATH, 169, 10))
        self.assertEqual(self.image.slots[int(loc['address'], 16)], loc['path_address'])
        loc['address'] = loc['path_address']
        with self.assertRaisesRegex(ValueError, 'placed bytes'):
            step.check(self.image, doc, self.body)
        doc = deepcopy(self.doc)
        doc['frame']['sites'][1][2] += 1
        with self.assertRaisesRegex(ValueError, 'unwind'):
            step.check(self.image, doc, self.body)

    def test_byte_mutations_and_truncation(self):
        for offset in (0, 0x26, 0x6d0, 0x736, 0x741, step.SIZE-1):
            changed = bytearray(self.body)
            changed[offset] ^= 1
            with self.subTest(offset=hex(offset)), self.assertRaises(ValueError):
                step.check(self.image, self.doc, changed)
        with self.assertRaisesRegex(ValueError, 'body or field count'):
            step.check(self.image, self.doc, self.body[:-1])

"""No added byte registrations. Verify the RE-009 typed checkpoint pair witnesses."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PAIR = ROOT/'research/work-items/RE-009-node115-abci-checkpoint-pairs'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import compare
from elf_index import unwind_index
from fde_extents import eh_frame_records

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EXPECTED = {
    0x22283f0: (0x2ce7d6e, 1955, 0x2297f40, 0x2bae5b0, 0x22962a0, 0x2bae250),
    0x223a070: (0x2bbb9b4, 1957, 0x2294b80, 0x2bbb0b0, 0x2295560, 0x2bbb250),
    0x5290590: (0x56767be, 2125, 0x531fe80, 0x547a880, 0x5320910, 0x547aa70),
    0x52a53b0: (0x537f224, 2038, 0x5321a20, 0x537ebf0, 0x5323e50, 0x537e940),
    0x52ce4c0: (0x5677f49, 2320, 0x531fe80, 0x548dce0, 0x5320910, 0x548e200),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class CheckpointPairs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PAIR/'pairs.json').read_bytes())
        cls.bodies = cls.report['bodies']
        cls.data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        sections, _ = unwind_index(cls.data)
        cls.sections = [s for s in sections if s['flags'] & 2 and s['type'] != 8]
        _, records = eh_frame_records(cls.data, sections)
        cls.frames = {r['start']: r for r in records}
        rela, = [s for s in sections if s['name'] == '.rela.dyn']
        raw = cls.data[rela['offset']:rela['offset']+rela['size']]
        cls.relative = {a:d for a, k, d in struct.iter_unpack('<QQq', raw) if k == 8}

    def read(self, va, n):
        s, = [s for s in self.sections if 0 <= va-s['address'] <= s['size']-n]
        off = s['offset'] + va-s['address']
        return self.data[off:off+n]

    def test_comparisons_and_one_explicit_profile_difference(self):
        self.assertEqual(self.report['node115'], TARGET)
        self.assertEqual(sha(self.data), TARGET)
        self.assertEqual({r['start'] for r in self.bodies.values() if r['matched']},
                         {r['start'] for r in self.bodies.values()})
        self.assertEqual([k for k, r in self.bodies.items() if not r['matched']], ['high_0x537ebf0'])
        self.assertEqual(len(self.bodies), 32)
        for k, r in self.bodies.items():
            a = r['start']
            src = bytes.fromhex(r['source'])
            target = self.read(a, self.frames[a]['end']-a)
            self.assertEqual(sha(src), r['source_sha256'])
            self.assertEqual(sha(target), r['target_sha256'])
            if not r['matched']:
                self.assertEqual((len(src), len(target)), (411, 403))
                with self.assertRaises(ValueError):
                    compare(src, target, r['relocations'])
                continue
            self.assertEqual(r['frame'], self.frames[a], k)
            self.assertEqual(bytes.fromhex(r['target']), target, k)
            cmp = compare(src, target, r['relocations'])
            self.assertEqual(cmp, r['comparison'])
            self.assertTrue(cmp['relocation_qualified'], k)
            for name in ('cie', 'fde', 'lsda'):
                if name in r:
                    saved = bytes.fromhex(r[name])
                    self.assertEqual(saved, self.read(r['frame'][name], len(saved)), k)
            bad = bytes([src[0]^1])+src[1:]
            self.assertFalse(compare(bad, target, r['relocations'])['relocation_qualified'])

    def check_destinations(self, r, refs):
        slots = {x['offset']:x for x in r['relocations']}
        for x in refs:
            off = x['offset']
            slot = slots[off]
            self.assertEqual((slot['width'], slot['addend']), (4, -4))
            pc = r['start']+off
            dest = pc+4+struct.unpack('<i', self.read(pc, 4))[0]
            self.assertEqual(dest, x['place'])
            self.assertEqual(self.relative[dest] if slot['kind'] == 9 else dest, x['destination'])

    def test_immediate_and_buffered_entries(self):
        self.assertEqual(len(self.report['paths']), 5)
        for path in self.report['paths']:
            r = self.bodies[path['sequence']]
            site = path['site']
            a = r['start']
            self.assertEqual(self.read(site, 1), b'\xe8')
            self.assertEqual(site+5+struct.unpack('<i', self.read(site+1, 4))[0], a)
            children = [self.bodies[k]['start'] for k in path['entries']]
            self.assertEqual((site, r['end']-a, *children), EXPECTED[a])
            refs = path['links']
            self.assertEqual([x['offset'] for x in refs], [x['offset'] for x in r['relocations']])
            self.check_destinations(r, refs)
            self.assertEqual([x['destination'] for x in refs if x['destination'] in children], children)
            self.assertEqual(self.read(r['location']+8, 16), struct.pack('<QII', 61, 525, 17))
            self.assertTrue(self.read(self.relative[r['location']], 61).endswith(b'rmp-serde/src/encode.rs'))
            self.assertEqual(self.relative[r['personality_slot']], 0x5cad7b0)
            table = bytes.fromhex(r['lsda'])
            self.assertEqual(len(table), 4+table[3])

    def test_scalar_kinds_and_hex_address(self):
        for r in self.bodies.values():
            if 'calls' not in r:
                continue
            self.check_destinations(r, r['calls'])
            scalar = [x['role'] for x in r['calls'] if x['role'] in ('write_uint', 'write_sint')]
            if r['label'] == 'PriorityGasPaid':
                self.assertEqual(scalar, ['write_uint']*2+['write_sint']*2)
            if r['label'] == 'BackstopLiquidatorTokenParams':
                self.assertEqual(scalar, ['write_uint']*3)
            if r['label'] == 'key':
                self.assertEqual(any(x['destination'] == 0x2eabb50 for x in r['calls']),
                                 r['start'] in (0x2297f40, 0x22962a0, 0x531fe80, 0x5320910))
        for k, keys in [('high_0x547a880', 'w u C P'), ('low_0x537ebf0', 'p P c'),
                        ('high_0x537f140', 'e er'), ('high_0x548dce0', 'o t'),
                        ('high_0x5184a30', 'n t'), ('high_0x5184630', 'n m')]:
            self.assertEqual(self.bodies[k]['keys'], keys.split())


if __name__ == '__main__':
    unittest.main()

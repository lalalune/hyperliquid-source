"""Independent checks of the node #115 register-form pretty JSON writer."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-005-i3912-validator-vote-json-siblings'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare
from elf_index import sections


class ValidatorPrettyRegister(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        packet = json.loads((HERE / 'records.json').read_bytes())
        cls.record, = packet['records']
        cls.node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        if hashlib.sha256(cls.node).hexdigest() != packet['target_sha256']:
            raise ValueError('wrong #115 target')
        cls.secs = {s['name']: s for s in sections(cls.node)}
        cls.source = (HERE / 'bodies.bin').read_bytes()

    def read(self, start, n, section='.text'):
        sec = self.secs[section]
        delta = start - sec['address']
        self.assertTrue(0 <= delta <= sec['size'] - n)
        offset = sec['offset'] + delta
        return self.node[offset:offset+n]

    def test_complete_writer(self):
        r = self.record
        self.assertEqual(r['start'], 0x46d1dd0)
        body = self.read(r['start'], 5480)
        self.assertEqual(hashlib.sha256(body).hexdigest(), r['target']['target_body_sha256'])
        self.assertEqual(hashlib.sha256(self.source).hexdigest(), r['source_body_sha256'])
        result = compare(self.source, body, r['relocations'])
        self.assertEqual(result, r['comparison'])
        self.assertTrue(result['relocation_qualified'])
        self.assertEqual((result['non_relocation_bytes'], result['raw_equal_bytes']), (4876, 4905))
        self.assertEqual([sum(q['kind'] == k for q in r['relocations']) for k in (2, 4, 9)], [31, 67, 53])
        self.assertEqual(len(r['frame']['sites']), 67)
        bad = bytearray(self.source)
        bad[0] ^= 1
        self.assertFalse(compare(bad, body, r['relocations'])['relocation_qualified'])

    def test_table_and_call_registers(self):
        va = self.record['start']
        dest = 0x7d7b58
        entries = struct.unpack('<7i', self.read(dest, 28, '.rodata'))
        self.assertEqual([dest+x-va for x in entries], [73, 1067, 747, 893, 576, 1239, 1282])
        for pc in (592, 763, 909, 1083):
            self.assertEqual(self.read(va+pc-6, 6), bytes.fromhex('b901000000e8'))
            self.assertEqual(va+pc+4+struct.unpack('<i', self.read(va+pc, 4))[0], 0x471cb10)
        self.assertEqual(self.read(va+1277, 1), b'\xe9')
        self.assertEqual(self.read(va+1408, 1), b'\xe8')
        self.assertEqual(va+1413+struct.unpack('<i', self.read(va+1409, 4))[0], 0x469a670)

    def test_immediate_helpers(self):
        helpers = self.record['helpers']
        self.assertEqual(sum(len(h['sites']) for h in helpers.values()), 120)
        self.assertEqual(sum(h['status'] == 'fixed-and-frame' for h in helpers.values()), 24)
        self.assertEqual(helpers['0x469a670']['sites'], [1409])
        self.assertEqual(helpers['0x469a670']['target_size'], 253)
        token = helpers['0x469a670']
        self.assertEqual(token['status'], 'fixed-and-frame')
        self.assertEqual(len(token['relocations']), 11)
        self.assertEqual(token['comparison']['non_relocation_bytes'], 209)
        self.assertEqual(token['comparison']['raw_equal_bytes'], 211)
        for addr, r in helpers.items():
            if r['status'] != 'fixed-and-frame':
                continue
            result = compare(bytes.fromhex(r['body']), self.read(int(addr, 16), r['target_size']), r['relocations'])
            self.assertTrue(result['relocation_qualified'])
            self.assertEqual(result, r['comparison'])

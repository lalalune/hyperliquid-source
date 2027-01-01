"""Independent checks of the tagged JSON writer and its helper comparisons."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-i3912-validator-vote-json'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare
from unwind_compare_115 import Image, TARGET_NAMES, FIELDS


class ValidatorVoteJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((PACKET / 'records.json').read_bytes())
        node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        if hashlib.sha256(node).hexdigest() != cls.data['target_sha256']:
            raise ValueError('unexpected #115 artifact')
        cls.node = Image(node, TARGET_NAMES)
        cls.blob = (PACKET / 'bodies.bin').read_bytes()

    def test_full_functions_and_unwind(self):
        pos = 0
        for rec in self.data['records']:
            va = rec['start']
            n = self.node.fdes[va]['end'] - va
            self.assertEqual(rec['source_offset'], pos)
            source = self.blob[pos:pos+n]
            pos += n
            code = self.node.body(va, n)
            self.assertEqual(hashlib.sha256(source).hexdigest(), rec['source_body_sha256'])
            result = compare(source, code, rec['relocations'])
            self.assertTrue(result['relocation_qualified'])
            self.assertEqual(result, rec['comparison'])
            frame = self.node.frame(va)
            for key in FIELDS:
                self.assertEqual(json.loads(json.dumps(frame[key], default=bytes.hex, sort_keys=True)), rec['frame'][key])
            for item in rec['target']['data'] + rec['target']['calls']:
                off = item['offset']
                self.assertEqual(va+off+4+struct.unpack_from('<i', code, off)[0], int(item['dest'], 16))
        self.assertEqual(pos, len(self.blob))

    def test_pretty_d_and_token_calls(self):
        r, = [r for r in self.data['records'] if r['start'] == 0x50cee10]
        c = r['comparison']
        self.assertEqual((c['bytes'], c['raw_equal_bytes'], c['non_relocation_bytes']), (5483, 4934, 4879))
        self.assertEqual(r['target']['data'][0]['table']['D'], 73)
        self.assertEqual(r['target']['data'][1]['literal'], 'D')
        self.assertEqual(r['helpers']['0x510d230']['sites'], [0xa8, 0x150])
        self.assertEqual(r['helpers']['0x50a3510']['sites'], [0x117, 0x1b9])
        token = r['helpers']['0x50ba9f0']
        self.assertEqual(token['sites'], [0x715])
        self.assertEqual((token['source_size'], token['target_size']), (256, 253))
        self.assertEqual(token['status'], 'rust-extent')
        self.assertEqual(sum(h['status'] == 'fixed-and-frame' for h in r['helpers'].values()), 23)

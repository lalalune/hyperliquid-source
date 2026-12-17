"""RE-002 #3920. Check the full #115 reduction and the 491-byte rejected build."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-vec-registry-reduction-link'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from elf_index import sections


class VecRegistryReduction(unittest.TestCase):
    def test_ordered_cleanup_and_rejected_extents(self):
        node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(sha256(node).hexdigest(),
                         'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        text, = [s for s in sections(node) if s['name'] == '.text']
        bias = text['offset'] - text['address']
        doc = load_registry(ROOT)
        w, = [r for r in doc['windows'] if r['id'] == 'node115-i3920-registry-collect-231ab80']
        self.assertEqual((w['target'], w['dependency'], w['start'], w['end']),
                         ('node115', 'rust-alloc', 0x231ab80, 0x231ad72))
        self.assertNotIn('comparison_mode', w)
        self.assertIsNone(w['relocations'])
        target = node[bias+w['start']:bias+w['end']]
        self.assertEqual(sha256(target).hexdigest(), w['target_body_sha256'])
        self.assertEqual((ROOT / w['source']['path']).read_bytes(), target)
        self.assertEqual((w['source']['offset'], w['source']['length']), (0, 498))
        caller = node[bias+0x2cf9fd0:bias+0x2cf9fd0+514]
        self.assertEqual(caller[239], 0xe8)
        self.assertEqual(0x2cf9fd0 + 244 + struct.unpack_from('<i', caller, 240)[0], w['start'])

        report = json.loads((ROOT / w['evidence']).read_bytes())
        record, = report['records']
        code = bytearray((PACKET / 'compiler-code.bin').read_bytes())
        self.assertEqual(sha256(code).hexdigest(), record['compiler_sha256'])
        self.assertEqual(sum(x == y for x, y in zip(code, target, strict=True)), 474)
        self.assertEqual([f['name'] for f in record['fields']], ['bcmp', '_rjem_sdallocx', '_rjem_sdallocx'] * 2)
        for f in record['fields']:
            offset = f['offset']
            self.assertEqual(code[offset-2:offset+4], bytes.fromhex('ff1500000000'))
            slot = {'bcmp': 0x64df9f8, '_rjem_sdallocx': 0x64df4a0}[f['name']]
            self.assertEqual((f['kind'], f['addend'], f['destination']), (9, -4, slot))
            struct.pack_into('<i', code, offset, slot - (w['start'] + offset + 4))
        self.assertEqual(code, target)
        for f in record['fields']:
            wrong = code.copy()
            wrong[f['offset']] ^= 8
            self.assertNotEqual(wrong, target)

        prior = w['prior_candidate']
        self.assertEqual(prior['comparison_mode'], 'extent-mismatch')
        old = prior['source']
        rejected = (ROOT / old['path']).read_bytes()[old['offset']:old['offset']+old['length']]
        self.assertEqual(len(rejected), 491)
        self.assertEqual(sha256(rejected).hexdigest(), old['body_sha256'])
        self.assertEqual(report['prior_candidate']['source_body_sha256'], old['body_sha256'])
        alternatives = (PACKET / 'alternatives.bin').read_bytes()
        self.assertEqual(alternatives[:491], rejected)
        self.assertEqual([(c['tag'], c['length'], c['exact']) for c in report['alternatives']],
                         [('prior', 491, False), ('whole', 504, False),
                          ('keep_first', 341, False), ('array', 498, True)])
        self.assertEqual(alternatives[-498:], (PACKET / 'compiler-code.bin').read_bytes())


if __name__ == '__main__':
    unittest.main()

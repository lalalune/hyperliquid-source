"""Offline comparison for the #115 VoteGlobalAction F second tuple field."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-005-i3912-vote-gas-tuple'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest  # noqa: E402
from elf_index import sections  # noqa: E402


class GasTuple(unittest.TestCase):
    def test_complete_function(self):
        doc = json.loads((HERE / 'comparison.json').read_text(encoding='utf-8'))
        r = doc['record']
        src = (HERE / 'bodies.bin').read_bytes()
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(doc['target_sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        self.assertEqual(digest(data), doc['target_sha256'])
        self.assertEqual((r['start'], r['end']), (0x4675050, 0x46755a0))
        text = next(s for s in sections(data) if s['name'] == '.text')
        offset = r['start'] - text['address'] + text['offset']
        raw = data[offset:offset + 1360]
        self.assertEqual(digest(src), r['source_body_sha256'])
        self.assertEqual(digest(raw), r['target_body_sha256'])
        fields = r['relocations']
        self.assertEqual(Counter(d['kind'] for d in fields), {2: 8, 4: 14, 9: 17})
        score = compare(src, raw, fields)
        self.assertEqual(score, {k: r[k] for k in score})
        self.assertEqual(score['raw_equal_bytes'], 1210)
        self.assertEqual(score['equal_non_relocation_bytes'], 1204)
        self.assertTrue(score['relocation_qualified'])

        def destinations(body):
            return [r['start'] + d['offset'] + 4 + struct.unpack_from('<i', body, d['offset'])[0]
                    for d in fields]

        self.assertEqual(destinations(raw), r['destinations'])
        self.assertEqual([v for _, v in r['strings']],
                         ['D', 'GasAuctionChange', 'GasAuctionChangeParams', 'd', 's', 'i', 'm', 'E'])
        changed = bytearray(raw)
        changed[0] ^= 1
        self.assertFalse(compare(src, changed, fields)['relocation_qualified'])
        for d in fields:
            changed = bytearray(raw)
            changed[d['offset']] ^= 1
            self.assertTrue(compare(src, changed, fields)['relocation_qualified'])
            self.assertNotEqual(destinations(changed), r['destinations'])
        with self.assertRaises(ValueError):
            compare(src, raw, fields + fields[:1])
        with self.assertRaises(ValueError):
            compare(src[:-1], raw, fields)


if __name__ == '__main__':
    unittest.main()

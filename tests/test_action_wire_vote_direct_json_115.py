"""Replay the direct #115 VoteGlobalAction JSON serializer without compiler dependencies."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-005-i3912-vote-direct-json'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest  # noqa: E402
from elf_index import sections  # noqa: E402


class DirectVoteJson(unittest.TestCase):
    def test_dispatcher_and_operands(self):
        doc = json.loads((HERE / 'comparison.json').read_text(encoding='utf-8'))
        row, = doc['records']
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(doc['target_sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        self.assertEqual(digest(data), doc['target_sha256'])
        ranges = [s for s in sections(data) if s['address'] and s['type'] != 8]

        def read(va, size):
            region = next(s for s in ranges if s['address'] <= va and va + size <= s['address'] + s['size'])
            start = va + region['offset'] - region['address']
            return data[start:start+size]

        start = 0x46b9320
        self.assertEqual((row['start'], row['end'], row['source_offset']), (start, 0x46bae39, 0))
        target = read(start, 6937)
        source = (HERE / 'bodies.bin').read_bytes()
        self.assertEqual(digest(target), row['target_body_sha256'])
        self.assertEqual(digest(source), row['source_body_sha256'])
        for pc in (0x36779f2, 0x46219fd):
            self.assertEqual(read(pc, 5), b'\xe8' + struct.pack('<i', start-pc-5))
        self.assertEqual(read(0x79cfe3, 2), b'QN')
        fields = row['relocations']
        self.assertEqual(Counter(d['kind'] for d in fields), {2: 128, 4: 157})
        score = compare(source, target, fields)
        self.assertEqual(score, {k: row[k] for k in score})
        self.assertEqual(score['raw_equal_bytes'], 5891)
        self.assertEqual(score['equal_non_relocation_bytes'], 5797)
        self.assertTrue(score['relocation_qualified'])
        destinations = {}
        for d in fields:
            off = d['offset']
            self.assertEqual((d['addend'], d['width'], source[off:off+4]), (-4, 4, bytes(4)))
            destinations[off] = start + off + 4 + struct.unpack_from('<i', target, off)[0]
        self.assertEqual(list(destinations.values()), row['destinations'])
        self.assertEqual(len(row['literals']), 127)
        for off, word in row['literals']:
            self.assertEqual(read(destinations[off], len(word)), word.encode())
        table = destinations[34]
        self.assertEqual(table, 0x7d701c)
        offsets = [table + n - start for n, in struct.iter_unpack('<i', read(table, 456))]
        self.assertEqual(offsets, row['variant_offsets'])
        self.assertEqual(len(set(offsets)), 114)
        self.assertEqual((start + offsets[77], start + offsets[110]), (0x46b954c, 0x46b936e))
        self.assertEqual(read(destinations[0x736], 1), b'u')
        self.assertEqual([destinations[n] for n in (0x5d, 0x746, 0x950, 0xc64, 0x104d, 0x1715)],
                         [0x4596820, 0x4734000, 0x4733610, 0x4734530, 0x45946e0, 0x4599a50])
        edges = [d['offset'] for d in fields if d['kind'] == 4]
        self.assertEqual(Counter(source[n-1] for n in edges), {0xe8: 129, 0xe9: 28})
        self.assertEqual(sorted(edges), sorted(off for h in row['helpers'] for off in h['sites']))
        registered = doc['helper_registrations']
        self.assertEqual({h['start'] for h in registered}, {destinations[n] for n in edges})
        self.assertEqual(len({h['id'] for h in registered}), 76)
        for h in registered:
            self.assertEqual(digest(read(h['start'], h['end'] - h['start'])), h['target_body_sha256'])
        self.assertEqual(sum(h['raw_equal_bytes'] == h['end'] - h['start'] for h in registered), 5)
        self.assertTrue(all(a['end'] <= b['start'] for a, b in zip(registered, registered[1:])))
        redirected = bytearray(target)
        struct.pack_into('<i', redirected, 0x950, destinations[0xc64]-start-0x954)
        self.assertTrue(compare(source, redirected, fields)['relocation_qualified'])
        self.assertNotEqual(start + 0x954 + struct.unpack_from('<i', redirected, 0x950)[0], destinations[0x950])
        self.assertFalse(compare(bytes([source[0] ^ 1]) + source[1:], target, fields)['relocation_qualified'])
        with self.assertRaises(ValueError):
            compare(source, target[:-1], fields)
        with self.assertRaises(ValueError):
            compare(source, target, fields + fields[:1])


if __name__ == '__main__':
    unittest.main()

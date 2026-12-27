"""RE-001 #3906. Check #115 compiler operands, table boundaries and data extents."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-001-i3906-foundation-rodata-operands'
R = runpy.run_path(str(P / 'replay.py'))


class FoundationOperands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob, cls.doc = R['measure']()
        cls.rows = cls.doc['records']

    def test_complete_windows(self):
        self.assertEqual(self.doc, json.loads((P / 'records.json').read_bytes()))
        self.assertEqual(self.blob, (P / 'placed.bin').read_bytes())
        self.assertEqual(len(self.blob), 1306)
        self.assertEqual(R['shard'](self.doc), json.loads(R['SHARD'].read_bytes()))
        shard = R['shard'](self.doc)['data_windows']
        self.assertEqual((len(shard), sum(x['size'] for x in shard)), (54, 1282))
        for shared in (0x453040, 0x4598a0):
            self.assertNotIn(shared, {x['address'] for x in shard})
            changed = deepcopy(self.doc)
            next(x for x in changed['records'] if x['address'] == hex(shared))['sha256'] = '0'*64
            with self.assertRaisesRegex(ValueError, 'shared literal'):
                R['shard'](changed)
        last = offset = 0
        for row in self.rows:
            addr = int(row['address'], 16)
            self.assertGreaterEqual(addr, last)
            last = addr + row['size']
            self.assertEqual(row['offset'], offset)
            offset += row['size']
        self.assertEqual(offset, len(self.blob))
        self.assertEqual(sum(len(r['sites']) for r in self.rows), 59)

    def test_table_entries_and_wrong_base(self):
        count = 0
        for r in self.rows:
            if r['kind'] != 'table':
                continue
            site, = r['sites']
            a = int(site['user'], 16)
            base = int(r['address'], 16)
            values = site['blocks']
            buf = self.blob[r['offset']:][:r['size']]
            self.assertEqual([base+v-a for v, in struct.iter_unpack('<i', buf)], values)
            self.assertNotEqual(R['encode_table'](a, base+4, values, set(values)), buf)
            for j in range(len(values)):
                bad = values.copy()
                bad[j] = -1
                with self.assertRaisesRegex(ValueError, 'jump outside'):
                    R['encode_table'](a, base, bad, set(values))
                count += 1
        self.assertEqual(count, 122)
        for a in ('0x1585050', '0x15a0890'):
            tables = [r for r in self.rows if r['kind'] == 'table' and r['sites'][0]['user'] == a]
            self.assertEqual([r['size'] for r in tables], [16]*3)
            self.assertEqual([r['sites'][0]['addend'] for r in tables], [-4, 12, 28])

    def test_overlap_controls(self):
        parts = [(10, 'bytes', b'abcd', {}), (12, 'bytes', b'cdxy', {})]
        self.assertEqual(R['combine'](parts)[0][2], b'abcdxy')
        for kind, body in [('bytes', b'ccxy'), ('table', b'cdxy')]:
            with self.assertRaisesRegex(ValueError, 'overlap'):
                R['combine']([parts[0], (12, kind, body, {})])
        by_addr = {r['address']: r for r in self.rows}
        self.assertEqual(len(by_addr['0x453040']['sites']), 2)
        self.assertEqual(by_addr['0x46a374']['size'], 43)
        self.assertEqual(len(by_addr['0x46a374']['sites']), 3)

    def test_sources_and_site_anchors(self):
        rows = R['read_inputs']()
        for key in ('source', 'relocations'):
            bad = deepcopy(rows[0])
            bad[key]['body_sha256' if key == 'source' else 'sha256'] = '0'*64
            with self.assertRaisesRegex(ValueError, 'compiler'):
                R['compiler'](bad)
        row = next(r for r in rows if r['start'] == 0x1585050)
        with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f:
            section = R['ELFFile'](f).get_section_by_name('.text')
            f.seek(section['sh_offset'] + row['start'] - section['sh_addr'])
            linked = bytearray(f.read(row['end'] - row['start']))
        md = R['cs'].Cs(R['cs'].CS_ARCH_X86, R['cs'].CS_MODE_64)
        md.detail = True
        R['derive'](row, linked, md)
        for offset, _ in row['sites']:
            bad = linked.copy()
            bad[offset] ^= 1
            with self.assertRaisesRegex(ValueError, 'linked destination'):
                R['derive'](row, bad, md)

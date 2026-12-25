"""One independently compiled RE-012 receive window, including all link fields."""
import json
from pathlib import Path
import runpy
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-012-i3911-b-blocking-recv'
V = runpy.run_path(str(P / 'verify.py'))
sys.path.insert(0, str(ROOT / 'tests'))
from replaced_rows import ReplacedRows  # noqa: E402
BP = V['bp']


class BlockingReceive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((P / 'records.json').read_text())
        cls.im = V['Image'](ROOT / 'artifacts/node/115/hl-node')
        cls.native = cls.im.read(V['START'], V['END']-V['START'])
        cls.obj = bytes.fromhex((P / 'rebuilt.hex').read_text())
        cls.link = bytes.fromhex((P / 'linked.hex').read_text())

    def test_registration(self):
        r = self.record
        self.assertEqual(BP.digest(self.im.data), V['SHA'])
        self.assertEqual(r['target_sha256'], V['SHA'])
        self.assertEqual(self.im.fdes[V['START']]['end'], V['END'])
        self.assertEqual(self.im.sites(V['START']), r['call_sites'])
        self.assertEqual(len(r['call_sites']), 13)
        self.assertEqual(BP.digest(self.link), r['linked_sha256'])
        self.assertEqual(BP.compare(self.link, self.native, []), r['linked_raw'])
        self.assertEqual(BP.compare(self.obj, self.native, r['relocations']), r['comparison'])
        self.assertFalse(r['comparison']['raw_equal'])
        self.assertTrue(r['comparison']['relocation_qualified'])
        shard = ROOT / 'research/byte-windows/transport-b-blocking-recv.json'
        row, = json.loads(shard.read_text())['windows']
        # RE-012-i3911-transport-relocations-final filled the fields and kept this row as prior_candidate.
        chain = ReplacedRows(ROOT, json.loads((ROOT / 'research/byte-windows.json').read_text()))
        row = chain.pinned(row, lambda old: old['source']['body_sha256'] == BP.digest(self.obj))
        self.assertEqual(row['source']['body_sha256'], BP.digest(self.obj))
        self.assertEqual(row['target_body_sha256'], BP.digest(self.native))
        self.assertEqual((row['start'], row['end']), (V['START'], V['END']))
        self.assertEqual(row['relocations']['pointer'], ['relocations'])

    def test_unmasked_bytes(self):
        fields = self.record['relocations']
        masked = set()
        for f in fields:
            off = f['offset']
            masked.update(range(off - (3 if f['kind'] == 22 else 0), off+4))
        self.assertEqual(len(masked), 200)
        for pos in set(range(len(self.obj))) - masked:
            damaged = bytearray(self.obj)
            damaged[pos] ^= 1
            self.assertFalse(BP.compare(damaged, self.native, fields)['relocation_qualified'])

    def test_referents_and_redirects(self):
        r = self.record
        self.assertEqual(len(r['bindings']), 47)
        for f, b in zip(r['relocations'], r['bindings'], strict=True):
            off = f['offset']
            self.assertEqual(off, b['offset'])
            self.assertEqual(self.obj[off:off+4], bytes(4))
            for idx, (body, start) in enumerate([(self.native, V['START']), (self.link, r['source_va'])]):
                def resolve(data):
                    if f['kind'] in (22, 23):
                        return struct.unpack_from('<i', data, off)[0]-b['member']
                    return V['w']['destination'](data, start, off)
                expected = b['bases'][idx] if 'bases' in b else b[('node_va', 'rust_va')[idx]]
                self.assertEqual(resolve(body), expected)
                altered = bytearray(body)
                altered[off] ^= 8
                self.assertNotEqual(resolve(altered), expected)
            if f['kind'] == 9:
                self.assertEqual(self.im.slots[b['node_va']], b['target'])
            if b['role'] == 'Location':
                self.assertEqual(V['location'](self.im, b['node_va'], V['SITES'][b['node_va']]),
                                 b['target'])
                self.assertNotEqual(b['target']['path_sha256'], b['source']['path_sha256'])

    def test_table_corruption(self):
        for row in self.record['bindings']:
            if 'methods' not in row:
                continue
            # Reconstruct the recorded source vtable for offline checker controls.
            methods = row['methods']
            n, b = row['node_va'], row['rust_va']
            extra = 24 if n in V['DEBUG'] else 0
            slots = {b+extra+8*i: m['source'] for i, m in enumerate(methods)}
            symbols = {m['source']: (m['method'], 0) for m in methods}
            class Recorded:
                def read(self, addr, size):
                    return struct.pack('<QQQ', 0, 0, 1)
            rust = Recorded()
            rust.slots = slots
            self.assertEqual(V['table'](self.im, rust, symbols, n, b), methods)
            for i, method in enumerate(methods):
                slot = n+extra+8*i
                original = self.im.slots[slot]
                try:
                    self.im.slots[slot] ^= 8
                    with self.assertRaisesRegex(ValueError, 'vtable method'):
                        V['table'](self.im, rust, symbols, n, b)
                finally:
                    self.im.slots[slot] = original


if __name__ == '__main__':
    unittest.main()

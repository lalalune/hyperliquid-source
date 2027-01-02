"""RE-009 issue 3923: end-of-block history record 0x5a03fa0 / 0x5a046f0 compiled bodies against node #115 (no rebuild)."""
import hashlib, json, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-009-node115-abci-end-block-history'
BIN = ROOT / 'artifacts/node/115/hl-node'


def text_bytes(va, n):
    from elftools.elf.elffile import ELFFile
    with open(BIN, 'rb') as f:
        t = ELFFile(f).get_section_by_name('.text')
        f.seek(t['sh_offset'] + va - t['sh_addr'])
        return f.read(n)


class HistoryRecord(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((P / 'compiled.json').read_text(encoding='utf-8'))
        self.bodies = (P / 'bodies.bin').read_bytes()

    def test_two_records(self):
        self.assertEqual([r['start'] for r in self.doc['records']], [0x5A03FA0, 0x5A046F0])

    def test_bytes_equal_outside_relocations(self):
        for r in self.doc['records']:
            body = self.bodies[r['source_offset']:r['source_offset'] + r['source_length']]
            self.assertEqual(hashlib.sha256(body).hexdigest(), r['source_body_sha256'])
            tb = text_bytes(r['start'], r['end'] - r['start'])
            self.assertEqual(hashlib.sha256(tb).hexdigest(), r['target_body_sha256'])
            self.assertEqual(len(body), len(tb))
            mask = {x['offset'] + k for x in r['relocations'] for k in range(x['width'])}
            self.assertEqual([i for i in range(len(tb)) if body[i] != tb[i] and i not in mask], [])
            self.assertEqual(sum(body[i] == tb[i] for i in range(len(tb))), r['comparison']['raw_equal_bytes'])

    def test_mutation_detected(self):
        r = self.doc['records'][0]
        body = bytearray(self.bodies[:r['source_length']])
        body[3] ^= 1
        tb = text_bytes(r['start'], r['end'] - r['start'])
        self.assertNotEqual(bytes(body), tb)
        self.assertIn(3, [i for i in range(len(tb)) if body[i] != tb[i]])

    def test_links_consistent(self):
        for r in self.doc['records']:
            self.assertTrue(r['comparison']['links_consistent'])
            self.assertEqual(len(r['comparison']['links']), 7)

    def test_controls_rejected(self):
        self.assertTrue(all(c['rejected'] for c in self.doc['controls']))
        self.assertEqual(len(self.doc['controls']), 2)

    def test_windows(self):
        w = json.loads((ROOT / 'research/byte-windows/abci-end-block-history.json').read_text(encoding='utf-8'))['windows']
        self.assertEqual([(x['start'], x['end'], x['component']) for x in w],
                         [(0x5A03FA0, 0x5A046EC, 'abci'), (0x5A046F0, 0x5A04E3C, 'abci')])


if __name__ == '__main__':
    unittest.main()

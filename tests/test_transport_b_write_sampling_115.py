"""RE-012 #3911. Check archived Rust bodies independently of the rebuild."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-i3911-b-write-sampling'
VERIFY = runpy.run_path(str(PACKET / 'verify.py'))
bp = VERIFY['bp']


class WriteSampling(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / 'records.json').read_text())
        cls.node = VERIFY['Image'](ROOT / 'artifacts/node/115/hl-node')
        cls.blob = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())

    def test_complete_comparisons_and_redirect_controls(self):
        self.assertEqual(bp.digest(self.node.data), VERIFY['SHA'])
        expected = [(0x4784750, 552, 496), (0x47832b0, 211, 189), (0x4784980, 56, 56),
                    (0x47835b0, 188, 162), (0x47837f0, 131, 119)]
        offset = 0
        for row, (start, size, raw) in zip(self.doc['records'], expected, strict=True):
            self.assertEqual((row['start'], row['end'], row['source_offset']),
                             (start, self.node.fdes[start]['end'], offset))
            self.assertEqual(row['end'] - start, size)
            self.assertEqual(row['call_sites'], self.node.sites(start))
            code = self.blob[offset:offset+size]
            offset += size
            target = self.node.read(start, size)
            self.assertEqual(bp.digest(code), row['source_body_sha256'])
            self.assertEqual(bp.digest(target), row['target_body_sha256'])
            fields = row['relocations']
            actual = bp.compare(code, target, fields)
            self.assertEqual(actual, row['comparison'])
            self.assertTrue(actual['relocation_qualified'])
            self.assertEqual(actual['raw_equal_bytes'], raw)
            masked = set()
            for field, binding in zip(fields, row['bindings'], strict=True):
                pos = field['offset']
                self.assertEqual(pos, binding['offset'])
                masked.update(range(pos, pos+4))
                for body, va, key in [(code, row['source_va'], 'source_va'), (target, start, 'target_va')]:
                    dest = VERIFY['destination']
                    self.assertEqual(dest(body, va, pos), binding[key])
                    redirected = bytearray(body)
                    redirected[pos] ^= 1
                    self.assertTrue(bp.compare(redirected, target, fields)['relocation_qualified'])
                    self.assertNotEqual(dest(redirected, va, pos), binding[key])
            for i in set(range(size)) - masked:
                wrong = bytearray(code)
                wrong[i] ^= 1
                self.assertFalse(bp.compare(wrong, target, fields)['relocation_qualified'])
        self.assertEqual(offset, len(self.blob))

    def test_factory_rejects_each_wrong_slot(self):
        table = VERIFY['TABLE']
        check = VERIFY['vtable']
        args = (self.node, table, VERIFY['DROP'], VERIFY['ONCE'], VERIFY['CALL'])
        self.assertEqual(check(*args), self.doc['target_vtable'])
        for delta in [0, 24, 32, 40]:
            self.node.slots[table + delta] ^= 1
            try:
                with self.assertRaisesRegex(ValueError, 'factory slot'):
                    check(*args)
            finally:
                self.node.slots[table + delta] ^= 1

    def test_registry_excludes_preexisting_drop(self):
        shard = ROOT / 'research/byte-windows/transport-b-write-sampling.json'
        rows = json.loads(shard.read_text())['windows']
        self.assertEqual({r['start'] for r in rows}, {0x4784750, 0x47832b0, 0x4784980, 0x47835b0})
        self.assertEqual({r['start'] for r in rows if r.get('dependency') == 'rust-core'},
                         {0x47832b0, 0x47835b0})

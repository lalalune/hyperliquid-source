"""Static controls for the lower #115 writer-overlap JSON path."""
from pathlib import Path
import json
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-012-i3911-a-delay'
# Several historical packets load distinct modules named proof and check.
with patch.object(sys, 'path', [str(HERE), *sys.path]), patch.dict(sys.modules):
    for name in ('proof', 'check', 'replay'):
        sys.modules.pop(name, None)
    import verify_delay as proof


class DelayReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = proof.image()
        cls.results = json.loads((HERE / 'records.json').read_text())
        cls.rec, = cls.results['records']
        cls.src = bytes.fromhex((HERE / 'rebuilt.hex').read_text())

    def test_complete_frame_and_corruptions(self):
        r = self.rec
        self.assertEqual(self.results['target_sha256'], proof.prior['SHA256'])
        self.assertEqual(self.im.exact_fde(proof.FRAME), (r['start'], r['end']))
        dst = self.im.read(r['start'], r['end']-r['start'])
        self.assertEqual(dst.hex(), r['target'])
        self.assertEqual(proof.sha(self.src), r['source_body_sha256'])
        self.assertEqual(proof.compare(self.src, dst, r['relocations']), r['comparison'])
        self.assertTrue(r['comparison']['relocation_qualified'])
        self.assertEqual(bytes.fromhex(r['lsda']['raw']), self.im.read(r['lsda']['address'], 40))
        covered = set()
        for rel, binding, pc in zip(r['relocations'], r['bindings'], proof.DEST, strict=True):
            off = rel['offset']
            self.assertEqual((binding['offset'], binding['destination']), (off, pc))
            self.assertEqual(proof.displacement(r['start'], dst, off), pc)
            covered.update(range(off, off+4))
            bad = bytearray(dst)
            bad[off] ^= 1
            self.assertNotEqual(proof.displacement(r['start'], bad, off), pc)
            if pc in proof.prior['SLOTS']:
                name, address = proof.prior['SLOTS'][pc]
                self.assertTrue(binding['symbol'].endswith(name))
                self.assertEqual(self.im.relative()[pc], address)
        self.assertEqual(len(covered), 56)
        for i in set(range(791)) - covered:
            bad = bytearray(dst)
            bad[i] ^= 1
            self.assertFalse(proof.compare(self.src, bytes(bad), r['relocations'])['relocation_qualified'])

    def test_drain_keys_and_allocator_slots(self):
        self.assertEqual(proof.destination(self.im, 0x4771af4), proof.FRAME)
        for ref, (_, field, pc, name) in zip(self.rec['schema']['keys'], proof.KEYS, strict=True):
            self.assertEqual(proof.destination(self.im, field), pc)
            self.assertEqual(self.im.read(pc, len(name)), name)
            self.assertEqual(name.decode(), ref['key'])
        for helper in self.results['reserve_paths']:
            self.assertEqual(self.im.exact_fde(helper['start'])[1], helper['start']+helper['length'])
            for call in helper['bindings']:
                self.assertEqual(proof.destination(self.im, helper['start']+call['offset']), call['destination'])
                if call['resolved']:
                    self.assertEqual(self.im.relative()[call['destination']], call['resolved'])

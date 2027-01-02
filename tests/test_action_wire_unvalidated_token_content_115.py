#!/usr/bin/env python3
"""Compiler-free check of RE-005-node115-unvalidated-token-content: bodies.bin equals the #115 ELF outside relocations."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry
from packet_files import as_registered

PACKET = ROOT / 'research/work-items/RE-005-node115-unvalidated-token-content'
ELF = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


@unittest.skipUnless(ELF.exists(), 'node #115 ELF not present')
class UnvalidatedTokenContent115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = ELF.read_bytes()
        cls.doc = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        shoff, = struct.unpack_from('<Q', cls.elf, 40)
        shnum, = struct.unpack_from('<H', cls.elf, 60)
        cls.secs = [struct.unpack_from('<IIQQQQ', cls.elf, shoff + 64 * i) for i in range(shnum)]

    def read(self, va, n):
        for _, typ, flags, addr, off, size in self.secs:
            if flags & 4 and addr <= va and va + n <= addr + size:
                return self.elf[off + va - addr: off + va - addr + n]
        raise AssertionError(hex(va))

    def pairs(self):
        for r in self.doc['records']:
            n = r['end'] - r['start']
            body = self.bodies[r['source_offset']:r['source_offset'] + n]
            yield r, body, self.read(r['start'], n)

    def test_target_digest(self):
        self.assertEqual(sha256(self.elf).hexdigest(), SHA)
        self.assertEqual(self.doc['target_sha256'], SHA)

    def test_bodies_equal_outside_relocations(self):
        self.assertEqual([r['va'] for r in self.doc['records']], ['0x50ba9f0', '0x469a670'])
        for r, body, target in self.pairs():
            self.assertEqual(sha256(body).hexdigest(), r['source_body_sha256'])
            self.assertEqual(sha256(target).hexdigest(), r['target_body_sha256'])
            res = compare(body, target, r['relocations'])
            self.assertTrue(res['relocation_qualified'], r['va'])
            self.assertEqual(res['non_relocation_bytes'], res['equal_non_relocation_bytes'])

    def test_flipped_unmasked_byte_fails(self):
        for r, body, target in self.pairs():
            masked = {x['offset'] + i for x in r['relocations'] for i in range(x.get('width', 4))}
            i = next(k for k in range(len(body)) if k not in masked)
            bad = bytearray(body)
            bad[i] ^= 0xff
            self.assertFalse(compare(bytes(bad), target, r['relocations'])['relocation_qualified'])

    def test_registered_windows_use_these_bodies(self):
        reg = {w['id']: w for w in as_registered(load_registry(ROOT)['windows'], PACKET.name)}
        for i, va in enumerate(['50ba9f0', '469a670']):
            w = reg['node115-aw-unvalidated-token-content-' + va]
            r = self.doc['records'][i]
            self.assertEqual((w['start'], w['end']), (r['start'], r['end']))
            orig = w
            while orig['source']['body_sha256'] != r['source_body_sha256'] and 'prior_candidate' in orig:
                orig = orig['prior_candidate']
            self.assertEqual(orig['source']['body_sha256'], r['source_body_sha256'])
            self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
            self.assertEqual(w['component'], 'action-wire')
            self.assertNotIn('dependency', w)


if __name__ == '__main__':
    unittest.main()

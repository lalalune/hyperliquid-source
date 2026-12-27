"""Offline checks for the node #115 0x2e20b00 ancestor-walk rebuild (no compiler)."""
import hashlib
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT/'research/work-items/RE-008-node115-c3926-ancestor-walk-match'
SHARD = ROOT/'research/byte-windows/consensus-3926-dec24.json'
NODE = ROOT/'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WALK, SIZE = 0x2e20b00, 1519
WINDOW = 'node115-consensus-ancestor-walk-2e20b00'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def text_bytes(blob, va, n):
    (shoff,) = struct.unpack_from('<Q', blob, 0x28)
    shentsize, shnum = struct.unpack_from('<HH', blob, 0x3a)
    for i in range(shnum):
        _, kind, flags, addr, off, size = struct.unpack_from('<IIQQQQ', blob, shoff + i*shentsize)
        if kind == 1 and flags & 4 and addr <= va and va + n <= addr + size:
            return blob[off + va - addr:off + va - addr + n]
    raise AssertionError('VA outside executable sections')


class AncestorWalkMatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((P/'records.json').read_text())
        cls.row = cls.records['comparison'][hex(WALK)]
        cls.shard = json.loads(SHARD.read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-c3926-ancestor-walk-match/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'cases.jsonl', 'records.json', 'validation.log', 'verify.py', 'walk.hex', 'walk.rs'])
        for line in (P/'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(sha((P/name).read_bytes()), digest, name)

    def test_target_body(self):
        blob = NODE.read_bytes()
        self.assertEqual(sha(blob), SHA)
        body = text_bytes(blob, WALK, SIZE)
        self.assertEqual(body.hex(), self.row['target'])
        (window,) = [w for w in self.shard['windows'] if w['id'] == WINDOW]
        self.assertEqual((window['start'], window['end']), (WALK, WALK + SIZE))
        self.assertEqual(window['target_body_sha256'], sha(body))

    def test_placement_reproduces_target(self):
        source = bytes.fromhex((P/'walk.hex').read_text().strip())
        self.assertEqual(source.hex(), self.row['source'])
        self.assertEqual(len(source), SIZE)
        placed, fields = bytearray(source), set()
        for at, kind, add, _name, dest in self.row['rela']:
            self.assertIn(kind, (2, 4, 9))
            self.assertEqual(source[at:at + 4], bytes(4))
            struct.pack_into('<i', placed, at, int(dest, 16) + add - WALK - at)
            fields.update(range(at, at + 4))
        target = bytes.fromhex(self.row['target'])
        self.assertEqual(bytes(placed), target)
        raw = {i for i, (a, b) in enumerate(zip(source, target)) if a != b}
        self.assertTrue(raw <= fields and len(fields) == 64)
        # Corruption control: any non-field byte flip breaks equality.
        for pos in (0, 0x4dd, SIZE - 1):
            mutant = bytearray(placed)
            mutant[pos] ^= 1
            self.assertNotEqual(bytes(mutant), target)

    def test_window_mask_matches_rela(self):
        (window,) = [w for w in self.shard['windows'] if w['id'] == WINDOW]
        while 'prior_candidate' in window:
            window = window['prior_candidate']
        self.assertNotIn('comparison_mode', window)
        orig = window
        while orig['relocations']['pointer'] != ['walk_relocations'] and 'prior_candidate' in orig:
            orig = orig['prior_candidate']
        self.assertEqual(orig['relocations']['pointer'], ['walk_relocations'])
        mask = [(r['offset'], r['kind'], r['addend']) for r in self.records['walk_relocations']]
        self.assertEqual(mask, [(at, kind, add) for at, kind, add, _, _ in self.row['rela']])
        pinned = self.shard['evidence_sha256']
        for path, digest in pinned.items():
            self.assertEqual(sha((ROOT/path).read_bytes()), digest, path)


if __name__ == '__main__':
    unittest.main()

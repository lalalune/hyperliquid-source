"""Reject swapped owner destinations even when the relocation mask agrees."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-runtime-high-nv-reject'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
import fde_extents


class Rejection(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET/'records.json').read_text())
        self.row, self.error = self.doc['records']

    def test_artifacts(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-runtime-high-nv-reject/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/src/lib.rs', 'model/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET/'MANIFEST.sha256').read_text().splitlines():
            digest, file = line.split('  ')
            self.assertEqual(hashlib.sha256((PACKET/file).read_bytes()).hexdigest(), digest)
        self.assertNotIn('registry+', (PACKET/'model/Cargo.lock').read_text())
        self.assertTrue(self.doc['control']['comparison']['relocation_qualified'])
        self.assertEqual(self.doc['control']['literal'], 'client block receiver CLOSED')
        for helper in self.doc['uncredited_callees']:
            self.assertTrue(helper['relocation_qualified'])
            if helper['role'] == 'rows':
                self.assertEqual(helper['bytes'], 155)
        shard = json.loads((ROOT/'research/byte-windows/fp-node-runtime.json').read_text())
        selected = [x for x in shard['windows'] if PACKET.name in (x.get('prior_candidate') or x)['evidence']]
        self.assertEqual([(x['start'], x['end']) for x in selected], [(0x5a52890, 0x5a5291e), (0x5a81590, 0x5a8164b)])

    def test_swapped_arc_rejected(self):
        node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(), self.doc['target_sha256'])
        start = self.row['start']
        frame, = (f for f in fde_extents.eh_frame_records(node)[1] if f['start'] == start)
        target = node[start-4096:frame['end']-4096]
        source = (PACKET/'bodies.bin').read_bytes()[:142]
        self.assertEqual(len(target), 142)
        self.assertEqual(node[frame['lsda']:frame['lsda']+12], bytes.fromhex('ffff0108150967001e700000'))
        slots = {26: 0x64e4f98, 61: 0x64e4fa0, 91: 0x64e4cb8, 130: 0x64e4fa0, 138: 0x63f0a50}

        def accepts(data):
            if not byte_progress.compare(source, data, self.row['relocations'])['relocation_qualified']:
                return False
            return all(start + off + 4 + struct.unpack_from('<i', data, off)[0] == slot
                       for off, slot in slots.items())

        self.assertTrue(accepts(target))
        changed = bytearray(target)
        struct.pack_into('<i', changed, 130, slots[26] - start - 134)
        self.assertTrue(byte_progress.compare(source, changed, self.row['relocations'])['relocation_qualified'])
        self.assertFalse(accepts(changed))

    def test_error_literal_and_landing_pad(self):
        node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        start = self.error['start']
        raw = node[start-4096:start-4096+187]
        source = (PACKET/'bodies.bin').read_bytes()[142:]
        self.assertEqual(hashlib.sha256(source).hexdigest(), self.error['source_body_sha256'])
        result = byte_progress.compare(source, raw, self.error['relocations'])
        self.assertEqual(result['equal_non_relocation_bytes'], 147)
        literal = start + 14 + struct.unpack_from('<i', raw, 10)[0]
        self.assertEqual(node[literal:literal+28], b'client block receiver closed')
        self.assertNotEqual(node[literal+1:literal+29], b'client block receiver closed')
        self.assertEqual(start + 173 + struct.unpack_from('<i', raw, 169)[0], self.row['start'])

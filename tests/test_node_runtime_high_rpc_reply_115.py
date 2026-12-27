"""Static controls for both success and error cleanup on node #115."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-runtime-high-rpc-reply'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
import fde_extents


class GossipReply(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET/'records.json').read_text())
        cls.node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        cls.compiled = (PACKET/'bodies.bin').read_bytes()

    def test_artifacts(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-runtime-high-rpc-reply/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/src/lib.rs', 'model/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET/'MANIFEST.sha256').read_text().splitlines():
            digest, file = line.split('  ')
            self.assertEqual(hashlib.sha256((PACKET/file).read_bytes()).hexdigest(), digest)
        self.assertNotIn('registry+', (PACKET/'model/Cargo.lock').read_text())
        self.assertEqual(hashlib.sha256(self.node).hexdigest(), self.doc['target_sha256'])
        frames = {f['start']: f['end'] for f in fde_extents.eh_frame_records(self.node)[1]
                  if f['start'] in (0x5a3b760, 0x5a4fa00)}
        shard = json.loads((ROOT/'research/byte-windows/fp-node-runtime.json').read_text())
        selected = [x.get('prior_candidate') or x for x in shard['windows'] if PACKET.name in (x.get('prior_candidate') or x)['evidence']]
        self.assertEqual([(x['start'], x['end']) for x in selected],
                         [(0x5a3b760, 0x5a3b772), (0x5a4fa00, 0x5a4fb20)])
        self.assertEqual(frames, {x['start']: x['end'] for x in selected})
        self.assertEqual([x['source']['offset'] for x in selected], [0, 18])

    def test_redirected_callees(self):
        for row, destinations in zip(self.doc['records'], [
            {5: 0x5a4b050, 14: 0x5a4fa00},
            {131: 0x5b4c550, 180: 0x64df4a0, 231: 0x51e8720, 276: 0x64df4a0, 284: 0x63f0a50}
        ], strict=True):
            start = row['start']
            target = self.node[start-4096:row['end']-4096]
            offset = row['source_offset']
            source = self.compiled[offset:offset+len(target)]
            fields = row['relocations']
            self.assertEqual([f['offset'] for f in fields], list(destinations))
            self.assertEqual(hashlib.sha256(source).hexdigest(), row['source_body_sha256'])
            self.assertEqual(hashlib.sha256(target).hexdigest(), row['target_body_sha256'])

            def matches(body):
                return all(start + i + 4 + struct.unpack_from('<i', body, i)[0] == addr
                           for i, addr in destinations.items())

            self.assertTrue(matches(target))
            for i, addr in destinations.items():
                changed = bytearray(target)
                different = next(a for a in destinations.values() if a != addr)
                struct.pack_into('<i', changed, i, different - start - i - 4)
                self.assertTrue(byte_progress.compare(source, changed, fields)['relocation_qualified'])
                self.assertFalse(matches(changed))

    def test_nested_witnesses(self):
        children = self.doc['uncredited_callees']
        self.assertEqual([x['start'] for x in children], [0x5a4b050, 0x5b4c550, 0x51e8720])
        for child in children:
            target = self.node[child['start']-4096:child['end']-4096]
            result = byte_progress.compare(bytes.fromhex(child['source_hex']), target, child['relocations'])
            self.assertTrue(result['relocation_qualified'])
        table = struct.unpack_from('<20i', self.node, 0x939338)
        self.assertEqual([0x939338 + x - 0x5a4b050 for x in table], self.doc['error_table'])
        self.assertEqual(self.doc['locations'], {'first': [600, 48], 'second': [198, 39]})

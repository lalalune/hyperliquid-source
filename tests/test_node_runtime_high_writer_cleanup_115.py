"""Offline regression checks for the two writer cleanup callees."""
import hashlib
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-runtime-high-writer-cleanup'


class WriterCleanup(unittest.TestCase):
    def test_pins_and_offline_sources(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-runtime-high-writer-cleanup/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, path = line.split('  ')
            self.assertEqual(hashlib.sha256((PACKET / path).read_bytes()).hexdigest(), digest)
        self.assertNotIn('registry+', (PACKET / 'model/Cargo.lock').read_text())

    def test_displacements_and_unwind(self):
        doc = json.loads((PACKET / 'records.json').read_text())
        node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(), doc['target_sha256'])
        bodies = (PACKET / 'bodies.bin').read_bytes()
        self.assertEqual(len(bodies), 357)
        self.assertEqual([r['start'] for r in doc['records']], [0x5b1e430, 0x5b1f0d0])
        self.assertEqual(doc['summary']['equal_non_relocation_bytes'], 297)
        for r in doc['records']:
            a, b = r['source_offset'], r['start']
            size = r['end'] - b
            source, target = bodies[a:a+size], node[b-4096:b-4096+size]
            self.assertEqual(hashlib.sha256(source).hexdigest(), r['source_body_sha256'])
            self.assertEqual(hashlib.sha256(target).hexdigest(), r['target_body_sha256'])
            for key in ('cfi', 'lsda_bytes'):
                self.assertEqual(r['source_frame'][key], r['target_frame'][key])
            masked = set()
            for field in r['relocations']:
                offset = field['offset']
                masked.update(range(offset, offset+4))
                self.assertEqual(field['kind'], 9 if field['role'] in
                                 ('_rjem_sdallocx', 'panic_in_cleanup') else 4)
                for side, data in [('source', source), ('target', target)]:
                    pc = r[side+'_frame']['start'] + offset + 4
                    disp = struct.unpack_from('<i', data, offset)[0]
                    self.assertEqual(pc + disp, field[side+'_operand'])
                    self.assertNotEqual(pc + (disp ^ 1), field[side+'_operand'])
            self.assertFalse({i for i in range(size) if source[i] != target[i]} - masked)

    def test_registered_only_complete_functions(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-node-runtime.json').read_text())
        windows = [w for w in shard['windows'] if PACKET.name in (w.get('prior_candidate') or w)['evidence']]
        self.assertEqual(sorted((w['start'], w['end']) for w in windows),
                         [(0x5b1e430, 0x5b1e559), (0x5b1f0d0, 0x5b1f10c)])

"""Static cleanup-path tests for the snapshot cross-worker result."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-runtime-high-snapshot-job'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
import fde_extents


def sha(data):
    return hashlib.sha256(data).hexdigest()


def operand(body, start, offset):
    return start + offset + 4 + struct.unpack_from('<i', body, offset)[0]


class SnapshotJob(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET/'records.json').read_text())
        cls.node = (ROOT/'artifacts/node/115/hl-node').read_bytes()

    def test_bindings(self):
        self.assertEqual(sha(self.node), self.doc['target_sha256'])
        helper = PACKET.parent / 'RE-012-node115-runtime-high-writer-cleanup/verify.py'
        self.assertEqual(sha(helper.read_bytes()), self.doc['helper_sha256'])
        self.assertEqual(len(bytes.fromhex(self.doc['default_threshold_hex'])), 124)
        self.assertNotIn('registry+', (PACKET/'model/Cargo.lock').read_text())
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET/'MANIFEST.sha256').read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/src/main.rs', 'offline.log', 'records.json', 'verify.py'})
        for line in (PACKET/'MANIFEST.sha256').read_text().splitlines():
            digest, file = line.split('  ')
            self.assertEqual(sha((PACKET/file).read_bytes()), digest)
        for pc, expected in self.doc['caller_evidence']['direct_calls'].items():
            va = int(pc, 16)
            code = self.node[va-4096:va-4096+5]
            self.assertEqual(code[0], 0xe8)
            self.assertEqual(operand(code, va, 1), int(expected, 16))
        frame, = (f for f in fde_extents.eh_frame_records(self.node)[1]
                  if f['start'] == 0x5a549a0)
        self.assertEqual(frame['end'], 0x5a54a3b)
        lsda = self.node[frame['lsda']:frame['lsda']+12]
        self.assertEqual(lsda, bytes.fromhex('ffff01082c056600316a0000'))
        self.assertEqual(lsda.hex(), self.doc['records'][0]['source_frame']['lsda_bytes'])

    def test_masked_redirects(self):
        row, = self.doc['records']
        body = self.node[row['start']-4096:row['end']-4096]
        built = (PACKET/'bodies.bin').read_bytes()
        self.assertEqual(sha(built), row['source_body_sha256'])
        self.assertEqual(sha(body), row['target_body_sha256'])
        result = byte_progress.compare(built, body, row['relocations'])
        self.assertEqual(result['equal_non_relocation_bytes'], 143)
        sites = {92: (9, 0x64df4a0), 143: (9, 0x64df4a0), 151: (4, 0x63f0a50)}
        for field in row['relocations']:
            off = field['offset']
            kind, expected = sites.pop(off)
            self.assertEqual(field['kind'], kind)
            self.assertEqual(operand(body, row['start'], off), expected)
            self.assertEqual(operand(built, row['source_frame']['start'], off),
                             field['source_operand'])
            altered = bytearray(body)
            altered[off] ^= 1
            self.assertTrue(byte_progress.compare(built, altered, row['relocations'])['relocation_qualified'])
            self.assertNotEqual(operand(altered, row['start'], off), expected)
        self.assertFalse(sites)

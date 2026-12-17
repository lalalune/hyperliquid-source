"""Check the two compiler candidates for node #115's TCP error cleanup."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from elf_index import sections  # noqa: E402


class TcpErrorPayloadDrop115Tests(unittest.TestCase):
    def test_complete_compiler_body_and_rejected_candidates(self):
        node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        text, = [s for s in sections(node) if s['name'] == '.text']
        shift = text['offset'] - text['address']
        rows = {w['start']: w for w in load_registry(ROOT)['windows']
                if w['target'] == 'node115' and w['start'] in (0x4ece0b0, 0x4ecdcc0)}
        w = rows[0x4ece0b0]
        prior = w['prior_candidate']
        self.assertEqual(prior['comparison_mode'], 'extent-mismatch')
        self.assertNotIn('comparison_mode', w)
        self.assertIsNone(w['relocations'])
        archive = bytes.fromhex((ROOT / prior['source']['path']).read_text())
        original = json.loads((ROOT / prior['evidence']).read_bytes())['records']
        report = json.loads((ROOT / w['evidence']).read_bytes())
        record, = report['records']
        build, = record['builds']
        self.assertEqual(original[31]['symbol'], original[42]['symbol'])
        for index, source, length in [(42, prior['source'], 66), (31, build['source'], 72)]:
            offset = source['offset']
            self.assertEqual((offset, length), (original[index]['source_offset'], original[index]['source_size']))
            self.assertEqual(source['body_sha256'], original[index]['source_body_sha256'])
            self.assertEqual(hashlib.sha256(archive[offset:offset + length]).hexdigest(), source['body_sha256'])

        actual = node[w['start'] + shift:w['end'] + shift]
        self.assertEqual(len(actual), 72)
        offset = build['source']['offset']
        body = bytearray(archive[offset:offset + 72])
        self.assertEqual(sum(a == b for a, b in zip(body, actual, strict=True)), 57)
        self.assertEqual([f[0] for f in build['fields']], [18, 41, 60, 68])
        for pos, kind, _, address, addend in build['fields']:
            self.assertIn(kind, (4, 9))
            struct.pack_into('<i', body, pos, address + addend - w['start'] - pos)
        self.assertEqual(body, actual)
        self.assertEqual(body, (ROOT / w['source']['path']).read_bytes())
        for pos in range(len(body)):
            changed = body.copy()
            changed[pos] ^= 1
            self.assertNotEqual(hashlib.sha256(changed).hexdigest(), w['target_body_sha256'])

        other = rows[0x4ecdcc0]
        self.assertEqual(other['prior_candidate']['comparison_mode'], 'extent-mismatch')
        self.assertEqual(other['prior_candidate']['source']['length'], 95)
        self.assertNotIn('comparison_mode', other)
        self.assertIsNone(other['relocations'])
        candidate = bytes.fromhex(report['proof']['rejected']['image'])
        target = node[other['start'] + shift:other['end'] + shift]
        self.assertEqual(len(candidate), 101)
        self.assertEqual([i for i, (a, b) in enumerate(zip(candidate, target, strict=True)) if a != b], [23, 58])

        packet = (ROOT / other['evidence']).parent
        replay = json.loads((packet / 'linked-comparison.json').read_bytes())
        self.assertEqual(replay['rejected'], report['proof']['rejected'])
        self.assertEqual(replay['prior']['source'], other['prior_candidate']['source'])
        record, = replay['records']
        body = bytearray((packet / 'compiler-code.bin').read_bytes())
        self.assertEqual(hashlib.sha256(body).hexdigest(), record['unlinked_sha256'])
        self.assertEqual(record['predictions'], replay['rejected']['fields'])
        for pos, kind, _, addr, addend in record['predictions']:
            self.assertEqual(body[pos:pos+4], bytes(4))
            self.assertIn(kind, (4, 9))
            struct.pack_into('<i', body, pos, addr + addend - other['start'] - pos)
        self.assertEqual(body, target)
        self.assertEqual(body, (ROOT / other['source']['path']).read_bytes())
        self.assertEqual(hashlib.sha256(body).hexdigest(), other['target_body_sha256'])
        for pos in (23, 58):
            self.assertEqual((candidate[pos], body[pos]), (0x8b, 0x8d))
            changed = body.copy()
            changed[pos] = candidate[pos]
            self.assertNotEqual(changed, target)

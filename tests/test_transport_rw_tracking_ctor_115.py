"""Committed-artifact checks for RE-012-node115-rw-tracking-ctor (0x4771dc0)."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-rw-tracking-ctor'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402


class RwTrackingCtor(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-rw-tracking-ctor/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'boundary/Cargo.toml', 'boundary/src/lib.rs', 'check.py', 'model/Cargo.toml', 'model/src/lib.rs', 'offline.log', 'rebuilt.hex', 'records.json', 'src/main.rs'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_bytes_are_relocation_qualified(self):
        records = json.loads((PACKET / 'records.json').read_text())['records']
        blob = bytes.fromhex((PACKET / 'rebuilt.hex').read_text().strip())
        node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        if hashlib.sha256(node).hexdigest() != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
            self.skipTest('node artifact unavailable')
        sys.path.insert(0, str(PACKET))
        import check
        expected = [(0x4771dc0, 421, 359), (0x567bc40, 259, 232)]
        self.assertEqual(len(records), 2)
        for record, (start, size, raw) in zip(records, expected):
            code = blob[record['source_offset']:record['source_offset'] + record['source_size']]
            self.assertEqual(hashlib.sha256(code).hexdigest(), record['source_body_sha256'])
            native = check.read_va(node, check.sections(node), record['start'], record['end'] - record['start'])
            result = bp.compare(code, native, record['relocations'])
            self.assertEqual((record['start'], len(code)), (start, size))
            self.assertTrue(result['relocation_qualified'])
            self.assertEqual(result['raw_equal_bytes'], raw)
            self.assertEqual(result, record['comparison'])
            self.assertTrue(record['referent_bijection'] and record['call_sites_equal'])
        self.assertTrue(records[0]['format_template_equal'] and records[0]['empty_table_constant_equal'])
        self.assertTrue(records[1]['calls_constructor'])

    def test_negative_control_bitflip(self):
        record = json.loads((PACKET / 'records.json').read_text())['records'][0]
        code = bytearray.fromhex((PACKET / 'rebuilt.hex').read_text().strip())[:record['source_size']]
        node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        sys.path.insert(0, str(PACKET))
        import check
        native = check.read_va(node, check.sections(node), record['start'], record['end'] - record['start'])
        code[10] ^= 1
        self.assertFalse(bp.compare(bytes(code), native, record['relocations'])['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()

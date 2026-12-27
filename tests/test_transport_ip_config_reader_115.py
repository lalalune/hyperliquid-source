"""Committed-artifact checks for RE-012-node115-ip-config-reader (0x47735e0)."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-ip-config-reader'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402


class IpConfigReader(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-ip-config-reader/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'boundary/Cargo.toml', 'boundary/src/lib.rs', 'check.py', 'model/Cargo.toml', 'model/src/lib.rs', 'offline.log', 'rebuilt.hex', 'records.json', 'reload/Cargo.toml', 'reload/src/lib.rs', 'src/main.rs', 'variants.py'])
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
        expected = [(0x47735e0, 810, 731), (0x50dd140, 810, 724), (0x4773910, 163, 128), (0x47739c0, 198, 155), (0x4773b10, 115, 87), (0x50dd470, 115, 85), (0x50dd570, 160, 122)]
        self.assertEqual(len(records), 7)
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
        for reader in records[:2]:
            self.assertEqual([x['shared_prefix'] for x in reader['rodata_literals']], [17, 2, 3])
        prefixes = [[x['shared_prefix'] for x in r['rodata_literals']] for r in records[2:]]
        self.assertEqual(prefixes, [[23, 0], [29], [13], [13], [23, 0]])
        for rmp in (records[2], records[6]):
            self.assertTrue(rmp['rodata_literals'][1]['jump_table_equal'])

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

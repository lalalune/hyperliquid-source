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
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_bytes_are_relocation_qualified(self):
        record = json.loads((PACKET / 'records.json').read_text())['records'][0]
        code = bytes.fromhex((PACKET / 'rebuilt.hex').read_text().strip())
        self.assertEqual(hashlib.sha256(code).hexdigest(), record['source_body_sha256'])
        node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        if hashlib.sha256(node).hexdigest() != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
            self.skipTest('node artifact unavailable')
        sys.path.insert(0, str(PACKET))
        import check
        native = check.read_va(node, check.sections(node), record['start'], record['end'] - record['start'])
        result = bp.compare(code, native, record['relocations'])
        self.assertEqual(len(code), 421)
        self.assertTrue(result['relocation_qualified'])
        self.assertEqual(result['raw_equal_bytes'], 359)
        self.assertEqual(result, record['comparison'])
        self.assertTrue(record['referent_bijection'] and record['format_template_equal']
                        and record['empty_table_constant_equal'] and record['call_sites_equal'])

    def test_negative_control_bitflip(self):
        record = json.loads((PACKET / 'records.json').read_text())['records'][0]
        code = bytearray.fromhex((PACKET / 'rebuilt.hex').read_text().strip())
        node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        sys.path.insert(0, str(PACKET))
        import check
        native = check.read_va(node, check.sections(node), record['start'], record['end'] - record['start'])
        code[10] ^= 1
        self.assertFalse(bp.compare(bytes(code), native, record['relocations'])['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()

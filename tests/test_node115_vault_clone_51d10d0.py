"""Check the rebuilt value clone 0x51d10d0 of BTreeMap<[u8; 20], Vault> and its registry row."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-010-node115-vault-clone-51d10d0'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('vault_clone_51d10d0', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class VaultClone51d10d0(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.code = (PACKET/'bodies.bin').read_bytes()
        cls.target = packet.insert.Target()

    def source(self, record):
        row = self.report['functions'][record['function']]
        code = self.code[row['source_offset']:row['source_offset']+row['length']]
        return code, row['relocations'], bytes.fromhex(row['exception_table'])

    def test_replay_reproduces_the_packet(self):
        report, code = packet.run()
        self.assertEqual(report, self.report)
        self.assertEqual(code, self.code)
        self.assertEqual(report['totals'], dict(functions=1, windows=1, bytes=818, relocation_fields=18))
        self.assertEqual([(r['start'], r['end']) for r in report['records']], [(0x51D10D0, 0x51D1402)])

    def test_one_changed_byte_or_table_is_rejected(self):
        for record in self.report['records']:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            packet.compare(self.target, record['start'], code, rows, table)
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                packet.compare(self.target, record['start'], changed, rows, table)

    def test_map_halves_are_the_registered_callees(self):
        operands = self.report['records'][0]['operands']
        self.assertIn('0x522bc40', [o.get('destination') for o in operands])
        self.assertIn('0x582f200', [o.get('destination') for o in operands])

    def test_registry_row_uses_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual(row["component"], "vaults")
            self.assertNotIn("relocations", row)
            self.assertEqual(row["target_body_sha256"], record["target_body_sha256"])
            row = row["prior_candidate"]
            self.assertEqual(row['end'], record['end'])
            self.assertEqual(row['source']['path'], str((PACKET/'bodies.bin').relative_to(ROOT)))
            self.assertEqual(row['source']['offset'], record['source_offset'])
            self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(row['dependency'], 'rust-core')


if __name__ == '__main__':
    unittest.main()

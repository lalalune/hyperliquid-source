"""Check the rebuilt info-api builder of RE-015-node115-info-api-collect-builder and its registry row."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-015-node115-info-api-collect-builder'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('info_api_collect_builder', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class InfoApiCollectBuilder(unittest.TestCase):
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
        self.assertEqual(report['totals'], dict(functions=1, windows=1, bytes=479, relocation_fields=7))
        self.assertEqual(self.report['records'][0]['start'], 0x2b91db0)

    def test_one_changed_byte_or_table_is_rejected(self):
        record = self.report['records'][0]
        code, rows, table = self.source(record)
        masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
        for at in (0, max(i for i in range(len(code)) if i not in masked)):
            changed = code[:at]+bytes([code[at] ^ 1])+code[at+1:]
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                packet.compare(self.target, record['start'], changed, rows, table)
        with self.assertRaisesRegex(ValueError, 'exception table'):
            packet.compare(self.target, record['start'], code, rows, table[:-1]+bytes([table[-1] ^ 1]))

    def test_one_symbol_cannot_reach_two_places(self):
        record = self.report['records'][0]
        code, rows, table = self.source(record)
        merged = [{**r, 'symbol': rows[0]['symbol']} if i == 1 else r for i, r in enumerate(rows)]
        with self.assertRaisesRegex(ValueError, 'one symbol to two places'):
            packet.compare(self.target, record['start'], code, merged, table)

    def test_operands_are_the_node_callees(self):
        operands = [o['destination'] for o in self.report['records'][0]['operands']]
        self.assertEqual(operands, ['0x2371da0', '0x236e390', '0x2374fc0', '0x2ca9f40', '0x1680cab', '0x2c8ce70',
                                    '0x63f0a50'])

    def test_registry_row_uses_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        record = self.report['records'][0]
        row, = packet_rows(ROOT, [rows[record['start']]], PACKET.name)
        self.assertEqual(row['end'], record['end'])
        self.assertEqual(row['component'], 'info-api')
        self.assertEqual(row['source']['path'], str((PACKET/'bodies.bin').relative_to(ROOT)))
        self.assertEqual(row['source']['offset'], record['source_offset'])
        self.assertEqual(row['relocations']['pointer'], ['records', 0, 'relocations'])
        self.assertEqual(row['target_body_sha256'], record['target_body_sha256'])


if __name__ == '__main__':
    unittest.main()

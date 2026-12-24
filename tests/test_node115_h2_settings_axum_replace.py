"""Check the h2 Settings::poll_send, axum replace_endpoint and anyhow drop comparison and its registry rows."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-002-node115-h2-settings-axum-replace'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('h2_settings_axum_replace', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class H2SettingsAxumReplace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET/'records.json').read_bytes())
        cls.code = (PACKET/'bodies.bin').read_bytes()
        cls.target = packet.insert.Target()

    def source(self, record):
        row = self.report['functions'][record['function']]
        code = self.code[row['source_offset']:row['source_offset']+row['length']]
        return code, row['relocations'], bytes.fromhex(row['exception_table'])

    def first(self, key):
        """A record and the index of its first relocation whose constant has the given key."""
        for record in self.report['records']:
            for i, row in enumerate(self.source(record)[1]):
                if key in row.get('constant', ()):
                    return record, i
        self.fail(key)

    def rejects(self, record, code, rows, table, text):
        with self.assertRaisesRegex(ValueError, text):
            packet.compare(self.target, record['start'], code, rows, table)

    def test_replay_reproduces_the_packet(self):
        report, code = packet.replay(self.target)
        self.assertEqual(json.loads(json.dumps(report)), self.report)
        self.assertEqual(code, self.code)

    def test_one_changed_byte_or_table_is_rejected(self):
        for record in self.report['records']:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            self.rejects(record, code[:at]+bytes([code[at] ^ 1])+code[at+1:], rows, table, 'outside its relocation fields')
            if table:
                self.rejects(record, code, rows, table[:-1]+bytes([table[-1] ^ 1]), 'exception table')

    def test_other_line_or_constant_is_rejected(self):
        for key, change, text in (('path', lambda c: c.update(line=c['line']+1), 'location'),
                                  ('bytes', lambda c: c.update(bytes=c['bytes'][:-2]+'%02x' % (int(c['bytes'][-2:], 16) ^ 1)), 'other constant')):
            record, i = self.first(key)
            code, rows, table = self.source(record)
            rows = copy.deepcopy(rows)
            change(rows[i]['constant'])
            self.rejects(record, code, rows, table, text)

    def test_one_symbol_must_have_one_destination(self):
        for record in self.report['records']:
            code, rows, table = self.source(record)
            calls = {}
            for i, (row, operand) in enumerate(zip(rows, record['operands'])):
                if row['symbol'] != 'constant' and 'destination' in operand:
                    calls.setdefault(operand['destination'], i)
            starts = [(int(d, 16), i) for d, i in calls.items() if int(d, 16) in self.target.fdes]
            pair = next(((a[1], b[1]) for a in starts for b in starts if a < b and rows[a[1]]['kind'] == rows[b[1]]['kind']
                         and not packet.same_function(self.target, a[0], b[0])), None)
            if pair:
                rows = copy.deepcopy(rows)
                rows[pair[1]]['symbol'] = rows[pair[0]]['symbol']
                self.rejects(record, code, rows, table, 'sends')
                return
        self.fail('no function with two callees')

    def test_harness_functions_and_first_party_paths_are_excluded(self):
        for row in self.report['functions']:
            self.assertIsNone(packet.HARNESS.search(row['symbol']))
            self.assertNotIn(row['crate'], ('p13n', 'p13app'))
        for record in self.report['records']:
            for operand in record['operands']:
                self.assertNotIn(operand.get('location', '/').split('/')[0], ('l1', 'base', 'node'))

    def test_registry_rows_use_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual((row['end'], row['evidence']), (record['end'], f'{packet.REL}/records.json'))
            self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertIn(row['dependency'], ('vendored-crates', 'rust-std'))


if __name__ == '__main__':
    unittest.main()

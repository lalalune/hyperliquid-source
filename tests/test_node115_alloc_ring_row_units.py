"""Replay the ring-to-vector conversions, reject changed inputs and check their registry rows."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-002-node115-alloc-ring-row-units'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
spec = importlib.util.spec_from_file_location('ring_row_units', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class RingRowUnits(unittest.TestCase):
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
        self.assertEqual((report, code), (self.report, self.code))

    def test_changed_code_table_and_destination_are_rejected(self):
        for function in range(len(self.report['functions'])):
            record = next(r for r in self.report['records'] if r['function'] == function)
            code, links, table = self.source(record)
            fields = {i for r in links for i in range(r['offset'], r['offset']+4)}
            at = max(i for i in range(len(code)) if i not in fields)
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                packet.compare(self.target, record['start'], code[:at]+bytes([code[at] ^ 1])+code[at+1:], links, table)
            with self.assertRaisesRegex(ValueError, 'exception table'):
                packet.compare(self.target, record['start'], code, links, table[:-1]+b'~' if table else b'~')
            swap = {'malloc': 'sdallocx', 'sdallocx': 'malloc', '16panic_in_cleanup': 'malloc'}
            ending = next(e for e in swap if any(r['symbol'].endswith(e) for r in links))
            swapped = [dict(r, symbol=swap[ending] if r['symbol'].endswith(ending) else r['symbol']) for r in links]
            self.assertNotEqual(swapped, links)
            with self.assertRaises(ValueError):
                packet.compare(self.target, record['start'], code, swapped, table)

    def test_registry_rows_use_the_packet(self):
        rows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual((row['end'], row['dependency']), (record['end'], 'rust-alloc'))
            orig = row
            while isinstance(orig.get('prior_candidate'), dict) and PACKET.name not in str(orig.get('evidence', '')):
                orig = orig['prior_candidate']
            self.assertEqual(orig['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(orig['source']['offset'], record['source_offset'])


if __name__ == '__main__':
    unittest.main()

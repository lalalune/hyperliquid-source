"""Check the 2,222-byte SetBole::clone copies rebuilt with two extra users of drop_in_place::<RateCurve>."""
import importlib.util
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-setbole-clone-rate-drop'
BASE = ROOT/'research/work-items/RE-001-node115-alt-vote-clones'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import load_registry  # noqa: E402
from packet_files import as_registered  # noqa: E402
spec = importlib.util.spec_from_file_location('setbole_clone_rate_drop', PACKET/'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class SetBoleCloneRateDrop(unittest.TestCase):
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
        self.assertEqual(report['totals'], dict(functions=1, windows=2, bytes=4444, relocation_fields=86))
        self.assertEqual(sorted(r['start'] for r in report['records']), [0x2934390, 0x5429dc0])

    def test_one_changed_byte_or_table_is_rejected(self):
        for record in self.report['records']:
            code, rows, table = self.source(record)
            masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
            at = max(i for i in range(len(code)) if i not in masked)
            packet.compare(self.target, record['start'], code, rows, table)
            with self.assertRaisesRegex(ValueError, 'outside its relocation fields'):
                packet.compare(self.target, record['start'], code[:at]+bytes([code[at] ^ 1])+code[at+1:], rows, table)
            with self.assertRaisesRegex(ValueError, 'exception table'):
                packet.compare(self.target, record['start'], code, rows, table[:-1]+b'\x7e' if table else b'\x7e')

    def test_base_packet_body_is_the_other_variant(self):
        base = json.loads((BASE/'records.json').read_bytes())
        lengths = {f['length'] for f in base['functions'] if '7SetBole' in f['symbol'] and f['kind'] == 'clone'}
        self.assertEqual(lengths, {2175})
        self.assertFalse({r['start'] for r in base['records']} & {r['start'] for r in self.report['records']})

    def test_registry_rows_use_the_packet(self):
        rows = {w['start']: w for w in as_registered(load_registry(ROOT)['windows'], PACKET.name) if w['target'] == 'node115'}
        for i, record in enumerate(self.report['records']):
            row = rows[record['start']]
            self.assertEqual(row['end'], record['end'])
            self.assertEqual(row['component'], 'action-wire')
            self.assertEqual(row['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(row['source']['offset'], record['source_offset'])

    def test_pins(self):
        reg = json.loads((ROOT/'research/byte-windows.json').read_text())
        for name in ('bodies.bin', 'records.json'):
            path = PACKET/name
            self.assertEqual(reg['evidence_sha256'][str(path.relative_to(ROOT))], sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()

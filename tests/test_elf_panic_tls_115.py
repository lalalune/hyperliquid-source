import copy
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-elf-panic-tls'
spec = importlib.util.spec_from_file_location('elf_panic_tls', PACKET / 'replay.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class PanicTls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET/'records.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET/'linked.bin').read_bytes()

    def test_complete_replay(self):
        self.assertEqual(audit.verify(self.records, self.bodies), self.records['metrics'])
        self.assertEqual(len(self.bodies), 64)

    def test_all_linked_bytes_matter(self):
        expected = audit.predict(self.records)
        self.assertEqual(expected, self.bodies)
        for i in range(len(expected)):
            corrupt = bytearray(self.bodies)
            corrupt[i] ^= 1
            self.assertNotEqual(corrupt, expected)

    def test_offset_symbol_and_addend(self):
        for key, value in [('offset', 20), ('symbol', 'GLOBAL_PANIC_COUNT'), ('addend', 0)]:
            data = copy.deepcopy(self.records)
            data['functions']['0x5c9f150']['relocations'][1][key] = value
            with self.assertRaises(ValueError):
                audit.predict(data)

    def test_caller_redirect(self):
        data = copy.deepcopy(self.records)
        row = data['functions']['0x5c9b316']
        next(r for r in row['relocations'] if r['offset'] == 0x2d)['symbol'] = 'is_zero_slow_path'
        with self.assertRaisesRegex(ValueError, 'wrong symbol'):
            audit.verify(data, self.bodies)

"""Offline regression controls for the node #115 sampler's linked operands."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-runtime-low-sampler-key'
spec = importlib.util.spec_from_file_location('sampler_key', PACKET / 'verify.py')
sample = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sample)


class SamplerKey(unittest.TestCase):
    def setUp(self):
        row, = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))['records']
        self.source = bytes.fromhex((PACKET / 'compiled.hex').read_text(encoding='utf-8'))
        self.target = bytes.fromhex(row['raw_target'])
        self.base = row['compiled_va']
        self.refs = row['relocations']
        self.bindings = [(19, b'\x48\x8d\x05', 2, 0x16620, 0x46dd620),
                         (38, b'\x48\x8d\x15', 2, 0x931e, 0x43b857),
                         (49, b'\xff\x15', 9, 0x50f20, 0x64df6f0)]

    def check(self):
        return sample.check_pair(self.source, self.target, self.base, sample.KEY,
                                 self.refs, self.bindings)

    def test_exact_operands(self):
        self.assertEqual(self.check()['equal_non_relocation_bytes'], 46)
        self.refs[0]['kind'] = 4
        with self.assertRaisesRegex(ValueError, 'relocation kind'):
            self.check()

    def test_wrong_literal_and_callee(self):
        self.source = bytearray(self.source)
        self.source[38] ^= 1
        with self.assertRaisesRegex(ValueError, 'linked destination'):
            self.check()
        self.source[38] ^= 1
        self.target = bytearray(self.target)
        self.target[49] ^= 1
        with self.assertRaisesRegex(ValueError, 'target destination'):
            self.check()

    def test_truncation_and_missing_field(self):
        self.target = self.target[:-1]
        with self.assertRaisesRegex(ValueError, 'extent'):
            self.check()
        self.refs.pop()
        with self.assertRaisesRegex(ValueError, 'relocation count'):
            self.check()

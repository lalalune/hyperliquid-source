"""Complete FDE bounds and corruption controls for the low-VA EVM byte reader."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-evm-sealedblock-seq-1802490'
spec = importlib.util.spec_from_file_location('evm_sealedblock', PACKET / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class SealedBlockByteReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / 'records.json').read_text())
        cls.body = (PACKET / 'body.bin').read_bytes()
        cls.node = v.elf.Target()
        cls.target = cls.node.read(v.START, v.END-v.START)
        cls.rels = [(r['offset'], r['kind'], r['object_symbol'], r['addend'])
                    for r in cls.records['relocations']]

    def test_complete_fde_unplaced_object_and_digest(self):
        self.assertEqual(self.node.fde[v.START], v.END)
        self.assertEqual(self.records['source_sha256'], v.sha(self.body))
        self.assertEqual(self.records['target_body_sha256'], v.sha(self.target))
        self.assertEqual(len(self.body), 225)
        diffs, mask = v.compare_body(self.body, self.target, self.rels)
        self.assertEqual(diffs, self.records['raw_diff_offsets'])
        self.assertEqual(len(mask), 40)
        self.assertEqual(len({r['object_symbol'] for r in self.records['relocations']}), 10)
        self.assertEqual(len({r['target'] for r in self.records['relocations']}), 10)

    def test_changed_opcode_is_rejected(self):
        bad = bytes([self.body[0] ^ 1]) + self.body[1:]
        with self.assertRaisesRegex(ValueError, 'non-relocation'):
            v.compare_body(bad, self.target, self.rels)

    def test_truncation_and_placed_operand_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'extent'):
            v.compare_body(self.body[:-1], self.target, self.rels)
        bad = bytearray(self.body)
        off = self.rels[0][0]
        bad[off:off+4] = self.target[off:off+4]
        with self.assertRaisesRegex(ValueError, 'RELA field'):
            v.compare_body(bad, self.target, self.rels)


if __name__ == '__main__':
    unittest.main()

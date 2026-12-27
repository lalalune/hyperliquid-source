import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-exchange-template-keywords'
spec = importlib.util.spec_from_file_location('exchange_template_keywords_run', PACKET / 'run.py')
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)


class ExchangeTemplateKeywordsTest(unittest.TestCase):
    def test_committed_comparison_reproduces(self):
        doc = run.verify()
        self.assertEqual((doc['start'], doc['end'], doc['built_size']), (0x4492F10, 0x4493241, 817))
        self.assertFalse(doc['relocation_qualified'])
        self.assertEqual(doc['raw_equal_bytes'], 739)
        self.assertEqual(len(doc['unmasked_unequal_offsets']), 19)
        for want in ('0x43bd910', '0x37c50e0', '0x43cd5b0', '0x44dbf70', '0x449f16', '0x7d27f6'):
            self.assertIn(want, doc['target_destinations'])

    def test_row_was_replaced_by_the_matching_source(self):
        shard = json.loads((ROOT / run.SHARD).read_text())
        rows = [w for w in shard['windows'] if w['id'] == run.ID]
        self.assertEqual(len(rows), 1)
        self.assertIn('RE-010-i3919-template-keyword-pair', rows[0]['evidence'])
        self.assertEqual(rows[0]['component'], 'exchange')

    def test_message_literal(self):
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(data[0x7D27F6:0x7D27F6 + 23], b'unused template keyword')


if __name__ == '__main__':
    unittest.main()

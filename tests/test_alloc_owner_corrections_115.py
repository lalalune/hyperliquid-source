import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-alloc-owner-corrections'
spec = importlib.util.spec_from_file_location('alloc_owner_corrections', PACKET / 'correct.py')
correct = importlib.util.module_from_spec(spec)
spec.loader.exec_module(correct)


class AllocOwnerCorrections(unittest.TestCase):
    def test_registry_carries_the_library_owner(self):
        correct.main([])

    def test_changed_proofs_are_rejected(self):
        row = json.loads((PACKET / 'owners.json').read_text())['corrections'][0]
        correct.check_proof(row)
        wrong_quote = copy.deepcopy(row)
        wrong_quote['proof']['quote'] = 'not in the packet'
        wrong_address = dict(row, start='0x7a7a7a7')
        for bad in (wrong_quote, wrong_address):
            with self.assertRaises(ValueError):
                correct.check_proof(bad)

    def test_held_windows_are_not_corrected(self):
        data = json.loads((PACKET / 'owners.json').read_text())
        self.assertFalse({r['start'] for r in data['held']} & {r['start'] for r in data['corrections']})


if __name__ == '__main__':
    unittest.main()

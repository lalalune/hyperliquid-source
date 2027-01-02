"""Offline replay of the packet RE-010-node115-vote-dex-asset-values (#3912)."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-vote-dex-asset-values'
spec = importlib.util.spec_from_file_location('vote_dex_asset_values_115_packet', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class VoteDexAssetValues(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = packet.Node()

    def test_replay(self):
        records, functions = packet.load()
        packet.replay(self.node, records, functions)
        self.assertEqual([(m['address'], m['bytes'], m['raw_equal'], len(m['fields'])) for m in records['models']], [('0x2c69d40', 2300, 2160, 36), ('0x55f6790', 2300, 2180, 36), ('0x55f5e90', 2300, 2180, 36)])

    def test_controls_are_rejected(self):
        packet.controls(self.node)

    def test_every_bound_destination_is_checked(self):
        """A wrong address for any symbol is refused."""
        records, functions = packet.load()
        for case, function in zip(packet.DOC['cases'], functions):
            for pattern in case['bindings']:
                wrong = copy.deepcopy(case)
                wrong['bindings'][pattern] = '0x1680c30' if case['bindings'][pattern] != '0x1680c30' else '0x1680c10'
                with self.assertRaises(SystemExit, msg=pattern):
                    packet.compare(self.node, wrong, copy.deepcopy(function))

    def test_every_byte_outside_the_fields_counts(self):
        records, functions = packet.load()
        for case, function in zip(packet.DOC['cases'], functions):
            fields = {r['offset'] + i for r in function['rel'] for i in range(4)}
            for at in range(0, len(function['body']), 7):
                changed = copy.deepcopy(function)
                changed['body'] = function['body'][:at] + bytes([function['body'][at] ^ 1]) + function['body'][at + 1:]
                if at in fields:
                    continue
                with self.assertRaises(SystemExit, msg=(case['address'], at)):
                    packet.compare(self.node, case, changed)

    def test_registry_rows_come_from_the_records(self):
        records, _ = packet.load()
        self.assertEqual(json.loads(packet.shard().read_text(encoding='utf-8'))['windows'], packet.windows(records))


if __name__ == '__main__':
    unittest.main()

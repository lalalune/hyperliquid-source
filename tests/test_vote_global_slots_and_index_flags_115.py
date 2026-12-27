"""Offline replay of the packet RE-010-node115-vote-global-slots-and-index-flags (#3912)."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-vote-global-slots-and-index-flags'
spec = importlib.util.spec_from_file_location('vote_global_slots_and_index_flags_115_packet', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class VoteGlobalSlotsAndIndexFlags115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = packet.Node()

    def test_replay(self):
        records, functions = packet.load()
        packet.replay(self.node, records, functions)
        self.assertEqual([(m['address'], m['bytes'], m['raw_equal'], len(m['fields'])) for m in records['models']], [('0x44da4f0', 590, 562, 8), ('0x420fe10', 681, 673, 2)])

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
        rows = json.loads(packet.shard().read_text())['windows']
        self.assertEqual(packet_rows(ROOT, rows, PACKET.name), packet.windows(records))


if __name__ == '__main__':
    unittest.main()

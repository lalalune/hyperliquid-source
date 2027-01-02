"""Wrapper and handler of every action in the three dispatch copies of node #115 (#3929)."""
import copy
import csv
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-action-entry-inventory'
spec = importlib.util.spec_from_file_location('action_entry_inventory_115', PACKET / 'inventory.py')
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)


class ActionEntryInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        cls.table = (PACKET / 'entries.tsv').read_text(encoding='utf-8')
        *_, cls.live, cls.live_table = inventory.build()

    def test_records_match_the_target(self):
        inventory.check(self.records, self.table, self.live, self.live_table)

    def test_handler_pairs_of_the_second_router_packet(self):
        rows = {(r['copy'], r['variant']): r['handler_va'] for r in csv.DictReader(self.table.splitlines(), delimiter='\t')}
        for variant, recording, timed in (
                ('vault_modify', '0x54a6e70', '0x54a6c40'), ('vault_transfer', '0x532f980', '0x532fa40'),
                ('vault_distribute', '0x53300a0', '0x5330160'), ('create_vault', '0x532e920', '0x532e770'),
                ('net_child_vault_positions', '0x5349ff0', '0x534a630'), ('sub_account_modify', '0x4d527c0', '0x4d52680'),
                ('sub_account_transfer', '0x5344c00', '0x5344a10'), ('sub_account_spot_transfer', '0x534acf0', '0x534aef0'),
                ('create_sub_account', '0x5343700', '0x5342e30')):
            self.assertEqual((rows['recording', variant], rows['timed', variant]), (recording, timed), variant)

    def test_changed_records_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'entries.tsv'):
            inventory.check(self.records, self.table.replace('0x54a6e70', '0x54a6c40'), self.live, self.live_table)
        for key, value, message in (('wrappers_calling_another_actions_handler', 2, 'another action'),
                                    ('distinct_wrappers', 91, 'share a wrapper')):
            bad = copy.deepcopy(self.records)
            bad['copies']['timed'][key] = value
            with self.assertRaisesRegex(ValueError, 'records.json'):
                inventory.check(bad, self.table, self.live, self.live_table)
            with self.assertRaisesRegex(ValueError, message):
                inventory.check(bad, self.table, bad, self.live_table)


if __name__ == '__main__':
    unittest.main()

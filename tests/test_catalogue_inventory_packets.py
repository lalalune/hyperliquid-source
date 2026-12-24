"""Controls for the inventory-packet reader behind module progress.

The packets under research/work-items/ are the denominator of the published
per-module percentages, so a row the reader silently drops, double-counts or
misreads moves the README numbers without any gate noticing.
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import catalogue

HEADER = 'start\tend\tsize\townership_status\n'
ROW = '0x100\t0x10a\t10\tevm_owned\n'
PACKET = 'RE-011-node115-evm-mapped-inventory'


class InventoryPacketTests(unittest.TestCase):
    def stage(self, folder, tsv=HEADER + ROW, records=None, packet=PACKET):
        root = Path(folder)
        path = root / 'research/work-items' / packet
        path.mkdir(parents=True)
        if tsv is not None:
            (path / 'inventory.tsv').write_text(tsv)
        if records is not None:
            (path / 'records.json').write_text(records)
        return root

    def code(self, root, windows=()):
        return catalogue.module_code(root, [{'id': 'evm'}, {'id': 'risk'}],
                                     {'windows': list(windows)})

    def refused(self, tsv=HEADER + ROW, records=None, packet=PACKET):
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, tsv, records, packet)
            with self.assertRaisesRegex(ValueError, 'Invalid inventory packet'):
                self.code(root)

    def test_valid_packet_counts_owned_rows_only(self):
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, HEADER + ROW
                              + '0x200\t0x214\t20\tregistered_elsewhere:risk\n'
                              + '0x300\t0x31e\t30\tcaller\n')
            self.assertEqual(self.code(root),
                             {'evm': {0x100: (10, False)}, 'risk': {}})

    def test_start_va_spelling_and_bom_header(self):
        tsv = '\ufeffstart_va\tend_va\tsize\tclass\n0x100\t0x10a\t10\towned\n'
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, tsv)
            self.assertEqual(self.code(root)['evm'], {0x100: (10, False)})

    def test_replaces_scope_of_hides_the_named_packet(self):
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, HEADER + ROW,
                              json.dumps({'replaces_scope_of': [
                                  'RE-011-node115-evm-owned-inventory']}))
            self.stage(folder, HEADER + '0x200\t0x214\t20\tevm_owned\n',
                       packet='RE-011-node115-evm-owned-inventory')
            self.assertEqual(self.code(root)['evm'], {0x100: (10, False)})

    def test_replaces_scope_of_cycle_is_refused(self):
        # Self-replacement is already refused; a cycle through other
        # packets hid every packet in it, dropping all of their
        # denominators silently.
        owned = 'RE-011-node115-evm-owned-inventory'
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, HEADER + ROW,
                              json.dumps({'replaces_scope_of': [owned]}))
            self.stage(folder, HEADER + '0x200\t0x214\t20\tevm_owned\n',
                       json.dumps({'replaces_scope_of': [PACKET]}),
                       packet=owned)
            with self.assertRaisesRegex(ValueError,
                                        'replaces_scope_of cycle'):
                self.code(root)
        third = 'RE-012-node115-risk-mapped-inventory'
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, HEADER + ROW,
                              json.dumps({'replaces_scope_of': [owned]}))
            self.stage(folder, HEADER + '0x200\t0x214\t20\tevm_owned\n',
                       json.dumps({'replaces_scope_of': [third]}),
                       packet=owned)
            self.stage(folder, HEADER + '0x300\t0x30a\t10\trisk_owned\n',
                       json.dumps({'replaces_scope_of': [PACKET]}),
                       packet=third)
            with self.assertRaisesRegex(ValueError,
                                        'replaces_scope_of cycle'):
                self.code(root)

    def test_same_start_same_size_merges_across_packets(self):
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, HEADER + ROW)
            self.stage(folder, HEADER + ROW,
                       packet='RE-011-node115-evm-owned-inventory')
            self.assertEqual(self.code(root)['evm'], {0x100: (10, False)})

    def test_records_must_be_a_duplicate_free_object(self):
        self.refused(records='{"replaces_scope_of": ["%s"],'
                             ' "replaces_scope_of": []}' % PACKET)
        self.refused(records='[]')
        self.refused(records='{')
        self.refused(records=json.dumps({'replaces_scope_of': PACKET}))
        self.refused(records=json.dumps({'replaces_scope_of': [1]}))
        self.refused(records=json.dumps({'replaces_scope_of': [PACKET, PACKET]}))
        self.refused(records=json.dumps({'replaces_scope_of': [PACKET]}))
        self.refused(records=json.dumps(
            {'replaces_scope_of': ['RE-011-node115-evm-owned-inventory']}))

    def test_tsv_shape_is_enforced(self):
        self.refused(tsv='')
        self.refused(tsv=HEADER)
        self.refused(tsv='start\tstart\tend\tsize\n0x999\t0x100\t0x10a\t10\n')
        self.refused(tsv='start\tend\n0x100\t0x10a\n')
        self.refused(tsv='end\tsize\n0x10a\t10\n')
        self.refused(tsv='start_va\tstart\tend\tsize\n0x100\t0x999\t0x10a\t10\n')
        self.refused(tsv=HEADER + '0x100\t0x10a\n')
        self.refused(tsv=HEADER + ROW.rstrip('\n') + '\tEXTRA\n')

    def test_extents_must_be_exact(self):
        self.refused(tsv=HEADER + '0x100\t0x10a\t999999\tevm_owned\n')
        self.refused(tsv=HEADER + '0x100\t0x10a\t-50\tevm_owned\n')
        self.refused(tsv=HEADER + '0x100\t0x100\t0\tevm_owned\n')
        self.refused(tsv=HEADER + '0x100\t0xf0\t10\tevm_owned\n')
        self.refused(tsv=HEADER + '-0x100\t-0xf6\t10\tevm_owned\n')
        self.refused(tsv=HEADER + '256\t266\t10\tevm_owned\n')
        self.refused(tsv=HEADER + '0x1_00\t0x10a\t10\tevm_owned\n')

    def test_duplicate_and_conflicting_starts_are_refused(self):
        self.refused(tsv=HEADER + ROW + '0x100\t0x164\t100\tevm_owned\n')
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, HEADER + ROW)
            self.stage(folder, HEADER + '0x100\t0x164\t100\tevm_owned\n',
                       packet='RE-011-node115-evm-owned-inventory')
            with self.assertRaisesRegex(ValueError, 'already inventoried'):
                self.code(root)

    def test_overlapping_extents_are_refused(self):
        # Within one packet: distinct starts, overlapping extents.
        self.refused(tsv=HEADER + ROW + '0x105\t0x10f\t10\tevm_owned\n')
        # Across mapped/owned packets for the same module.
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, HEADER + ROW)
            self.stage(folder, HEADER + '0x105\t0x10f\t10\tevm_owned\n',
                       packet='RE-011-node115-evm-owned-inventory')
            with self.assertRaisesRegex(ValueError, 'overlaps another inventoried'):
                self.code(root)
        # Partially overlapping a registered window (different start).
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, HEADER + '0x208\t0x218\t16\tevm_owned\n')
            window = {'target': 'node115', 'component': 'evm', 'start': 0x200,
                      'bytes': 16, 'relocation_qualified': False}
            with self.assertRaisesRegex(ValueError, 'overlaps a registered window'):
                self.code(root, windows=[window])

    def test_window_inside_an_inventoried_function_counts_once(self):
        def window(start, size):
            return {'target': 'node115', 'component': 'evm', 'start': start,
                    'bytes': size, 'relocation_qualified': True}
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, HEADER + '0x200\t0x210\t16\tevm_owned\n')
            # A matched suffix leaves only the prefix uncompared.
            self.assertEqual(self.code(root, [window(0x206, 10)])['evm'],
                             {0x200: (6, False), 0x206: (10, True)})
            self.assertEqual(self.code(root, [window(0x202, 4), window(0x20a, 2)])['evm'],
                             {0x200: (10, False), 0x202: (4, True), 0x20a: (2, True)})
            # A window that runs past the end of the function is still refused.
            for bad in ([window(0x206, 11)], [window(0x202, 4), window(0x20a, 7)]):
                with self.assertRaisesRegex(ValueError, 'overlaps a registered window'):
                    self.code(root, bad)

    def test_adjacent_extents_still_count(self):
        with tempfile.TemporaryDirectory() as folder:
            root = self.stage(folder, HEADER + ROW
                              + '0x10a\t0x114\t10\tevm_owned\n')
            self.assertEqual(self.code(root)['evm'],
                             {0x100: (10, False), 0x10a: (10, False)})

    def test_symlinked_packet_file_is_refused(self):
        with tempfile.TemporaryDirectory() as folder, \
                tempfile.TemporaryDirectory() as elsewhere:
            root = self.stage(folder, tsv=None)
            outside = Path(elsewhere) / 'outside.tsv'
            outside.write_text(HEADER + ROW)
            packet = root / 'research/work-items' / PACKET
            (packet / 'inventory.tsv').symlink_to(outside)
            with self.assertRaisesRegex(ValueError, 'outside the repository'):
                self.code(root)


if __name__ == '__main__':
    unittest.main()

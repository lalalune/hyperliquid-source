"""elf_index and fde_extents read retained inventories through one reader.

Both modules used to carry their own weaker copy of the inventory loader:
duplicate keys were refused, but NaN/Infinity/1e999, invalid UTF-8, a
top-level list, and truncated or mistyped documents all loaded, so an
inventory the reproduction gate (tools/reproduce.py) rejects could still
supply the fde_count_eh_frame_hdr both index gates compare against -- and
a missing count leaked a KeyError traceback instead of a ValueError.
Now both route through reproduce.load_inventory, and the count is
extracted once by elf_index.expected_unwind_count.
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import elf_index
import fde_extents

ROOT = Path(__file__).resolve().parents[1]
LOADERS = (elf_index.load_inventory, fde_extents.load_inventory)
COUNTERS = (elf_index.expected_unwind_count, fde_extents.expected_unwind_count)


def valid_inventory():
    return {
        'file_size': 4096,
        'elf_type': 'DYN (PIE)',
        'machine': 'x86-64',
        'entry': '0x1000',
        'sections': {'.text': 1024, '.tm_clone_table': 0},
        'has_symtab': False,
        'debug_sections': [],
        'fde_count_eh_frame_hdr': 7,
        'git_build_stamps': [],
        'rustc_commits': [],
        'source_roots': [],
        'first_party_crates': {'node': 1},
        'first_party_files': {'node': ['main.rs']},
        'vendored_crates': {},
        'forked_crates': {},
        'std_deps': {},
        'registry_crates': {},
    }


class InventoryReaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'inventory.json'

    def write(self, value):
        if isinstance(value, bytes):
            self.path.write_bytes(value)
        elif isinstance(value, str):
            self.path.write_text(value, encoding='utf-8')
        else:
            self.path.write_text(json.dumps(value, sort_keys=True), encoding='utf-8')
        return self.path

    def refused(self, value):
        """Every loader/counter refuses, and the file is byte-unchanged."""
        path = self.write(value)
        before = path.read_bytes()
        for load in LOADERS + COUNTERS:
            with self.assertRaises(ValueError):
                load(path)
        self.assertEqual(path.read_bytes(), before)

    def test_live_inventories_are_positive_controls(self):
        # The committed records both gates read must pass unchanged, with
        # the same counts as before, and stay byte-identical on disk.
        for name, count in [('hl-node-115', 135313), ('hl-visor', 11028)]:
            path = ROOT / 'research' / 'imported' / f'{name}.inventory.json'
            before = path.read_bytes()
            for load in LOADERS:
                self.assertEqual(load(path)['fde_count_eh_frame_hdr'], count)
            for counter in COUNTERS:
                self.assertEqual(counter(path), count)
            self.assertEqual(path.read_bytes(), before)

    def test_valid_inventory_loads_through_both_modules(self):
        doc = valid_inventory()
        path = self.write(doc)
        for load in LOADERS:
            self.assertEqual(load(path), doc)
        for counter in COUNTERS:
            self.assertEqual(counter(path), 7)

    def test_unknown_field_tolerated_for_forward_compatibility(self):
        doc = valid_inventory()
        doc['future_writer_field'] = {'nested': [1, 'two', None]}
        path = self.write(doc)
        for counter in COUNTERS:
            self.assertEqual(counter(path), 7)

    def test_duplicate_keys_refused_at_any_depth(self):
        text = json.dumps(valid_inventory(), sort_keys=True)
        self.refused(text[:-1] + ', "fde_count_eh_frame_hdr": 999}')
        self.refused('{"sections": {".text": 1, ".text": 2}}')

    def test_non_json_and_non_finite_numbers_refused(self):
        for token in ['NaN', 'Infinity', '-Infinity', '1e999']:
            doc = json.dumps(valid_inventory(), sort_keys=True).replace('4096', token, 1)
            self.refused(doc)

    def test_invalid_utf8_and_malformed_json_refused(self):
        self.refused(b'\xff{"fde_count_eh_frame_hdr": 7}')
        self.refused('{"fde_count_eh_frame_hdr": 7')
        self.refused('')

    def test_top_level_must_be_an_object(self):
        for value in [[], [7], 'inventory', 7, None, True]:
            self.refused(value)

    def test_truncated_inventory_refused(self):
        # The exact document the old loaders accepted as a clean load.
        self.refused({'first_party_files': {}, 'fde_count_eh_frame_hdr': 1})
        doc = valid_inventory()
        del doc['sections']
        self.refused(doc)

    def test_count_must_be_an_exact_non_negative_int(self):
        for bad in [True, 7.0, -1, '7', None, [7]]:
            doc = valid_inventory()
            doc['fde_count_eh_frame_hdr'] = bad
            self.refused(doc)

    def test_mistyped_writer_fields_refused(self):
        for field, bad in [('file_size', 4096.0), ('file_size', 0),
                           ('has_symtab', 0), ('entry', '4096'),
                           ('sections', {'.text': -1}),
                           ('first_party_files', {'node': 'main.rs'})]:
            doc = valid_inventory()
            doc[field] = bad
            self.refused(doc)

    def test_missing_count_is_value_error_not_key_error(self):
        # A valid inventory without .eh_frame_hdr has no count; loading it
        # still works, but the gates must refuse cleanly.
        doc = valid_inventory()
        del doc['fde_count_eh_frame_hdr']
        path = self.write(doc)
        before = path.read_bytes()
        for load in LOADERS:
            self.assertNotIn('fde_count_eh_frame_hdr', load(path))
        for counter in COUNTERS:
            with self.assertRaisesRegex(ValueError, 'missing fde_count'):
                counter(path)
        self.assertEqual(path.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()

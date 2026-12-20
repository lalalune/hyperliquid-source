"""Validated-reader tests for the inventory reproduction gate."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from reproduce import inventories_equal, load_inventory, validate_inventory

ROOT = Path(__file__).resolve().parents[1]


def valid_inventory():
    return {
        'file_size': 105896032,
        'elf_type': 'DYN (PIE)',
        'machine': 'x86-64',
        'entry': '0x1419300',
        'sections': {'.text': 83719936, '.tm_clone_table': 0},
        'has_symtab': False,
        'debug_sections': [],
        'comment': ['rustc version 1.95.0'],
        'build_id': 'ac2880fcda5e49007a8e4fb1ea6aa7dd1b2eae01',
        'needed': ['libc.so.6'],
        'dynsym_count': 510,
        'fde_count_eh_frame_hdr': 135313,
        'eh_frame_hdr_encodings': ['0x1b', '0x3', '0x3b'],
        'git_build_stamps': [],
        'rustc_commits': ['59807616e1fa2540724bfbac14d7976d7e4a3860'],
        'source_roots': [],
        'first_party_crates': {'node': 12},
        'first_party_files': {'node': ['main.rs']},
        'vendored_crates': {'serde': ['1.0.0']},
        'forked_crates': {},
        'std_deps': {},
        'registry_crates': {},
    }


def load_text(text):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'inventory.json'
        if isinstance(text, bytes):
            path.write_bytes(text)
        else:
            path.write_text(text, encoding='utf-8')
        return load_inventory(path)


def load_value(value):
    return load_text(json.dumps(value))


class ValidatedInventoryTests(unittest.TestCase):
    def test_live_imported_inventories_are_valid_controls(self):
        # The committed records the gate compares against must pass the
        # reader unchanged and re-serialize byte-identically (modulo the
        # trailing newline one of them carries).
        for name in ('hl-node-115', 'hl-visor'):
            path = ROOT / 'research/imported' / f'{name}.inventory.json'
            with self.subTest(name=name):
                value = load_inventory(path)
                self.assertTrue(inventories_equal(value, copy.deepcopy(value)))
                self.assertEqual(
                    json.dumps(value, indent=1),
                    path.read_text(encoding='utf-8').rstrip('\n'))

    def test_valid_inventory_unchanged(self):
        value = valid_inventory()
        self.assertEqual(load_value(value), value)
        # The writer's integer fallback for unnamed ELF header values.
        value['elf_type'] = 2
        value['machine'] = 0x3E
        self.assertEqual(load_value(value), value)
        # Conditional fields may be absent entirely.
        for field in ('comment', 'build_id', 'needed', 'dynsym_count',
                      'fde_count_eh_frame_hdr', 'eh_frame_hdr_encodings'):
            del value[field]
        self.assertEqual(load_value(value), value)

    def test_exact_type_equality(self):
        # Plain json.loads equality conflated each of these pairs.
        for left, right in (({'has_symtab': 0}, {'has_symtab': False}),
                            ({'file_size': 105896032.0},
                             {'file_size': 105896032}),
                            ({'sections': {'.bss': False}},
                             {'sections': {'.bss': 0}}),
                            ([1, [True]], [1, [1]])):
            with self.subTest(left=left, right=right):
                self.assertFalse(inventories_equal(left, right))
                self.assertTrue(inventories_equal(left, copy.deepcopy(left)))

    def test_duplicate_keys_refused_at_any_depth(self):
        text = json.dumps(valid_inventory())
        for raw in ('{"file_size": 1, ' + text[1:],
                    text.replace('".text": 83719936',
                                 '".text": 1, ".text": 83719936')):
            with self.subTest(raw=raw[:60]):
                with self.assertRaisesRegex(ValueError, 'duplicate key'):
                    load_text(raw)

    def test_non_json_and_non_finite_numbers_refused(self):
        text = json.dumps(valid_inventory())
        for token in ('NaN', 'Infinity', '-Infinity', '1e999'):
            with self.subTest(token=token):
                with self.assertRaisesRegex(ValueError, 'Invalid inventory'):
                    load_text(text.replace('105896032', token))

    def test_malformed_documents_refused(self):
        for raw in (b'not json', b'', b'{"file_size": "\xff"}', '[]', 'null',
                    '"inventory"', '42'):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(ValueError, 'Invalid inventory'):
                    load_text(raw)

    def test_missing_or_mistyped_writer_fields_refused(self):
        mutations = []
        for field in valid_inventory():
            value = valid_inventory()
            if field in ('comment', 'build_id', 'needed', 'dynsym_count',
                         'fde_count_eh_frame_hdr', 'eh_frame_hdr_encodings'):
                continue  # conditional fields, covered above
            del value[field]
            mutations.append((f'missing {field}', value))
        for field, bad in (
                ('file_size', 0), ('file_size', -1), ('file_size', True),
                ('file_size', 105896032.0), ('elf_type', ''), ('elf_type', None),
                ('machine', ['x86-64']), ('entry', '1419300'),
                ('entry', 0x1419300), ('sections', []),
                ('sections', {'.text': -1}), ('sections', {'.text': False}),
                ('sections', {'': 1}), ('has_symtab', 0), ('has_symtab', 'no'),
                ('debug_sections', '.debug_info'), ('debug_sections', [1]),
                ('comment', 'rustc'), ('build_id', '0xac28'),
                ('needed', [None]), ('dynsym_count', -1),
                ('dynsym_count', 510.0), ('fde_count_eh_frame_hdr', True),
                ('eh_frame_hdr_encodings', ['1b']),
                ('first_party_crates', {'node': '12'}),
                ('first_party_files', {'node': 'main.rs'}),
                ('vendored_crates', {'serde': [1]}),
                ('forked_crates', {'fork': -2}),
                ('registry_crates', [])):
            value = valid_inventory()
            value[field] = bad
            mutations.append((f'{field}={bad!r}', value))
        for label, value in mutations:
            with self.subTest(label=label):
                with self.assertRaisesRegex(ValueError, 'Invalid inventory'):
                    validate_inventory(value, 'test')

    def test_writer_spellings_are_canonical(self):
        for field, bad in (('elf_type', -1), ('elf_type', 0x10000),
                           ('machine', -62), ('machine', 0x1_0000),
                           ('entry', '0x01419300'),
                           ('build_id', 'ac288'),
                           ('eh_frame_hdr_encodings', ['0x03']),
                           ('sections', {1: 5}),
                           ('first_party_files', {1: ['main.rs']})):
            value = valid_inventory()
            value[field] = bad
            with self.subTest(field=field, bad=bad):
                with self.assertRaisesRegex(ValueError, 'Invalid inventory'):
                    validate_inventory(value, 'test')
        value = valid_inventory()
        value['elf_type'] = 0xFFFF
        value['entry'] = '0x0'
        self.assertEqual(validate_inventory(value, 'test'), value)

    def test_unknown_fields_still_compared_exactly(self):
        value = valid_inventory()
        value['future_field'] = {'count': 1}
        self.assertEqual(load_value(value), value)
        other = copy.deepcopy(value)
        other['future_field'] = {'count': True}
        self.assertFalse(inventories_equal(value, other))


if __name__ == '__main__':
    unittest.main()

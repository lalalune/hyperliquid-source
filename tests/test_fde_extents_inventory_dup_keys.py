"""fde_extents must reject duplicate keys in the retained inventory input.

Sibling of #155 (elf_index) and open #142 (catalogue): fde_extents'
main() compares its parsed unwind-table count against the retained
inventory's fde_count_eh_frame_hdr, but loads that inventory with plain
json.loads, so a duplicated fde_count_eh_frame_hdr key is silently
resolved to its last value — a corrupted inventory passes the gate
whenever the last copy matches. Catalogue's loads of the same inventory
files are covered by #142; this loader is not.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from fde_extents import load_inventory


def _load_text(text):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / 'inv.json'
        p.write_text(text)
        return load_inventory(p)


class InventoryDuplicateKeyTests(unittest.TestCase):
    def test_duplicate_fde_count_rejected(self):
        text = ('{"first_party_files": {}, "fde_count_eh_frame_hdr": 999,'
                ' "fde_count_eh_frame_hdr": 1}')
        with self.assertRaises(ValueError):
            _load_text(text)

    def test_duplicate_nested_key_rejected(self):
        with self.assertRaises(ValueError):
            _load_text('{"first_party_files": {"base": ["a.rs"], "base": ["b.rs"]},'
                       ' "fde_count_eh_frame_hdr": 1}')

    def test_clean_inventory_still_loads(self):
        # A complete inventory: the loader is the shared validated reader
        # (tools/reproduce.py), so a truncated document no longer loads.
        inventory = {
            'file_size': 4096, 'elf_type': 'DYN (PIE)', 'machine': 'x86-64',
            'entry': '0x1000', 'sections': {'.text': 1024},
            'has_symtab': False, 'debug_sections': [],
            'fde_count_eh_frame_hdr': 1, 'git_build_stamps': [],
            'rustc_commits': [], 'source_roots': [],
            'first_party_crates': {}, 'first_party_files': {},
            'vendored_crates': {}, 'forked_crates': {}, 'std_deps': {},
            'registry_crates': {},
        }
        doc = _load_text(json.dumps(inventory, sort_keys=True))
        self.assertEqual(doc['fde_count_eh_frame_hdr'], 1)


if __name__ == '__main__':
    unittest.main()

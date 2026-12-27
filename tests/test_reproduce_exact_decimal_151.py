import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import json, tempfile
import reproduce as r

BASE = {
    'file_size': 1234, 'elf_type': 'DYN', 'machine': 'x86-64',
    'entry': '0x1000', 'sections': {'.text': 16}, 'has_symtab': False,
    'debug_sections': [], 'git_build_stamps': [], 'rustc_commits': [],
    'source_roots': [], 'first_party_crates': {}, 'first_party_files': {},
    'vendored_crates': {}, 'forked_crates': {}, 'std_deps': {},
    'registry_crates': {},
}

def load(extra_spelling):
    text = json.dumps(BASE)[:-1] + f', "extra": {extra_spelling}' + '}'
    with tempfile.TemporaryDirectory() as td:
        path = Path(td)/'inv.json'
        path.write_text(text)
        return r.load_inventory(path)

class T(unittest.TestCase):
    def test_nonzero_decimal_does_not_collapse_to_zero(self):
        tiny = load('1e-999')
        zero = load('0.0')
        self.assertNotEqual(tiny['extra'], 0)
        self.assertFalse(r.inventories_equal(tiny, zero))
    def test_exact_type_distinctions_kept(self):
        self.assertFalse(r.inventories_equal(load('1.0'), load('1')))
        self.assertTrue(r.inventories_equal(load('1.5'), load('1.5')))
        self.assertTrue(r.inventories_equal(load('0.0'), load('0.0')))
if __name__=='__main__': unittest.main()

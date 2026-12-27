import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)

import unittest
m = load('reproduce')
def inventory(section_size):
    return {'file_size': 100, 'elf_type': 'DYN', 'machine': 'x86-64',
            'entry': '0x1000', 'sections': {'.text': section_size},
            'has_symtab': False, 'debug_sections': [], 'git_build_stamps': [],
            'rustc_commits': [], 'source_roots': [], 'first_party_crates': {},
            'first_party_files': {}, 'vendored_crates': {}, 'forked_crates': {},
            'std_deps': {}, 'registry_crates': {}}
class T(unittest.TestCase):
    def test_section_larger_than_file_is_refused(self):
        with self.assertRaises(ValueError):
            m.validate_inventory(inventory(101), 'test')
    def test_section_equal_to_file_still_validates(self):
        value = inventory(100)
        self.assertIs(m.validate_inventory(value, 'test'), value)
if __name__ == '__main__': unittest.main()

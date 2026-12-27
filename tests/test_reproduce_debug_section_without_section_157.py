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
def inventory(debug):
    return {'file_size': 4096, 'elf_type': 'DYN', 'machine': 'x86-64',
            'entry': '0x1000', 'sections': {'.text': 16},
            'has_symtab': False, 'debug_sections': debug,
            'git_build_stamps': [], 'rustc_commits': [], 'source_roots': [],
            'first_party_crates': {}, 'first_party_files': {},
            'vendored_crates': {}, 'forked_crates': {}, 'std_deps': {},
            'registry_crates': {}}
class T(unittest.TestCase):
    def test_debug_section_absent_from_sections_is_refused(self):
        with self.assertRaises(ValueError):
            m.validate_inventory(inventory(['.debug_info']), 'test')
    def test_debug_section_present_in_sections_validates(self):
        value = inventory(['.text'])
        self.assertIs(m.validate_inventory(value, 'test'), value)
if __name__ == '__main__': unittest.main()

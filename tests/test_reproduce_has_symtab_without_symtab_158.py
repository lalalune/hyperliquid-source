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
def inventory(has_symtab, sections):
    return {'file_size': 4096, 'elf_type': 'DYN', 'machine': 'x86-64',
            'entry': '0x1000', 'sections': sections, 'has_symtab': has_symtab,
            'debug_sections': [], 'git_build_stamps': [], 'rustc_commits': [],
            'source_roots': [], 'first_party_crates': {}, 'first_party_files': {},
            'vendored_crates': {}, 'forked_crates': {}, 'std_deps': {},
            'registry_crates': {}}
class T(unittest.TestCase):
    def test_has_symtab_without_symtab_section_is_refused(self):
        with self.assertRaises(ValueError):
            m.validate_inventory(inventory(True, {'.text': 16}), 'test')
    def test_has_symtab_with_symtab_section_still_validates(self):
        value = inventory(True, {'.text': 16, '.symtab': 24})
        self.assertIs(m.validate_inventory(value, 'test'), value)
if __name__ == '__main__': unittest.main()

import importlib.util, os, pathlib, unittest
TOOL = "reproduce"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _valid():
    return {
        'file_size': 1, 'elf_type': 'ET_EXEC', 'machine': 'EM_X86_64',
        'entry': '0x1000', 'sections': {}, 'has_symtab': True,
        'debug_sections': [], 'git_build_stamps': [],
        'rustc_commits': [], 'source_roots': [],
        'first_party_crates': {}, 'first_party_files': {},
        'vendored_crates': {}, 'forked_crates': {}, 'std_deps': {},
        'registry_crates': {},
    }

class T(unittest.TestCase):
    def test_mutated_required_table_waves_truncated_inventory(self):
        orig_req, orig_opt = dict(m._REQUIRED), dict(m._OPTIONAL)
        m._REQUIRED.clear()
        m._OPTIONAL.clear()
        try:
            with self.assertRaises(ValueError):
                m.validate_inventory({'file_size': 1}, 'test')
        finally:
            m._REQUIRED.clear(); m._REQUIRED.update(orig_req)
            m._OPTIONAL.clear(); m._OPTIONAL.update(orig_opt)
    def test_well_formed_control(self):
        value = _valid()
        self.assertIs(m.validate_inventory(value, 'test'), value)
        with self.assertRaises(ValueError):
            m.validate_inventory({'file_size': 1}, 'test')

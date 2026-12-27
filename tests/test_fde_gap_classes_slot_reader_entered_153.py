import importlib, importlib.util, os, sys, types, unittest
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
sys.modules.setdefault('elf_index', types.SimpleNamespace(sections=lambda d: []))
sys.modules.setdefault('fde_extents', types.SimpleNamespace(fde_extents=lambda d: None))
sys.modules.setdefault('gnu_binutils', types.SimpleNamespace(validated_banner=lambda n, t: None))
f = load('fde_gap_classes')
ISLAND = {'start': 0x1000, 'end': 0x1010, 'gap_start': 0x1000, 'sha256': 'a' * 64,
          'instructions': 2, 'invalid_encodings': 0, 'zero_bytes_only': False,
          'endbr64': [0x1000]}
class T(unittest.TestCase):
    def test_slot_read_island_is_entered_not_unreferenced(self):
        # role() makes a relocation-slot read an entry path, and the row
        # already lists it under entrypoints_with_slot_reader; classifying
        # the same island 'unreferenced' (and its endbr64 not entered)
        # contradicts both.
        row = f.island_row(ISLAND, [{'island': 0x1000, 'target': 0x1000,
                                     'role': 'slot_reader'}])
        self.assertEqual(row['entrypoints_with_slot_reader'], ['0x1000'])
        self.assertEqual(row['class'], 'entered')
        self.assertEqual(row['endbr64_not_entered'], 0)
    def test_unreferenced_and_entry_controls(self):
        self.assertEqual(f.island_row(ISLAND, [])['class'], 'unreferenced')
        self.assertEqual(f.island_row(ISLAND, [])['endbr64_not_entered'], 1)
        row = f.island_row(ISLAND, [{'island': 0x1000, 'target': 0x1000,
                                     'role': 'entry'}])
        self.assertEqual(row['class'], 'entered')
        self.assertEqual(row['endbr64_not_entered'], 0)
if __name__ == '__main__': unittest.main()

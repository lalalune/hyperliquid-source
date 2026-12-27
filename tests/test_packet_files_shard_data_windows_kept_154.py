import importlib, importlib.util, json, os, sys, tempfile, types, unittest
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
# Stub the sibling imports; only unchanged() is under test.
bp = types.ModuleType('byte_progress')
bp.compare = lambda *a: {}
bp.digest = lambda data: ''
bp.load_registry = lambda root: {'windows': [], 'data_windows': []}
bp.loads_evidence = lambda raw: json.loads(raw)
sys.modules['byte_progress'] = bp
ei = types.ModuleType('elf_index'); ei.sections = lambda data: []
sys.modules['elf_index'] = ei
m = load('packet_files')
WINDOW = {'id': 'a', 'component': 'x', 'start': 16, 'end': 32}
DATA_ROW = {'id': 'd', 'component': 'y', 'address': 64, 'size': 8}
class T(unittest.TestCase):
    def unchanged(self, live):
        with tempfile.TemporaryDirectory() as tmp:
            shard = Path(tmp) / 'research/byte-windows/shard.json'
            shard.parent.mkdir(parents=True)
            shard.write_text(json.dumps(live))
            expected = {'schema_version': 1, 'windows': [WINDOW],
                        'data_windows': [DATA_ROW]}
            cwd = os.getcwd(); os.chdir(tmp)
            try:
                return m.unchanged('research/byte-windows/shard.json',
                                   json.dumps(expected).encode())
            finally:
                os.chdir(cwd)
    def test_dropped_data_window_is_not_unchanged(self):
        live = {'schema_version': 1, 'windows': [WINDOW], 'data_windows': []}
        self.assertFalse(self.unchanged(live))
        live['data_windows'] = [{**DATA_ROW, 'address': 128}]
        self.assertFalse(self.unchanged(live))
    def test_kept_data_window_with_owner_correction_is_unchanged(self):
        live = {'schema_version': 1,
                'windows': [WINDOW, {'id': 'other', 'component': 'z'}],
                'data_windows': [{**DATA_ROW, 'component': 'corrected'}]}
        self.assertTrue(self.unchanged(live))
if __name__ == '__main__': unittest.main()

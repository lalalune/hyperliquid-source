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
sys.modules.setdefault('byte_progress', types.SimpleNamespace(
    load_registry=lambda *a: {'windows': []}))
m = load('vaults_registry_i3925')
def index_with(shards):
    tmp = tempfile.TemporaryDirectory(); root = Path(tmp.name)
    (root/'research').mkdir()
    idx = root/'research'/'byte-windows.json'
    idx.write_text(json.dumps({'schema_version': 1, 'shards': shards,
                               'windows': [{'id': 'w1'}]}))
    shard = root/'research'/'shard.json'
    shard.write_text(json.dumps({'schema_version': 1, 'windows': []}))
    m.ROOT = root
    return tmp, idx
class T(unittest.TestCase):
    def test_index_listed_as_own_shard_refused(self):
        tmp, idx = index_with(['research/byte-windows.json'])
        with tmp, self.assertRaises(ValueError):
            m.read_index(idx)
    def test_other_shard_accepted(self):
        tmp, idx = index_with(['research/shard.json'])
        with tmp:
            self.assertEqual(m.read_index(idx)['shards'], ['research/shard.json'])
if __name__ == '__main__': unittest.main()

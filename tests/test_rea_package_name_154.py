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
sys.modules.setdefault('doctor', types.SimpleNamespace(locate_ghidra=lambda: None))
sys.modules.setdefault('artifacts', types.SimpleNamespace(
    check=lambda *a: None, load_manifest=lambda *a: {'files': []},
    manifest_path_key=lambda p: p))
rea = load('rea')
class T(unittest.TestCase):
    def run_main(self, metadata):
        tmp = tempfile.TemporaryDirectory(); root = Path(tmp.name)
        pkg = root/'node_modules'/'rea-agents'; pkg.mkdir(parents=True)
        (pkg/'package.json').write_text(json.dumps(metadata))
        launched = []
        old = (rea.ROOT, rea.find_node, rea.environment, rea.os.execvpe, rea.os.chdir)
        rea.ROOT = root
        rea.find_node = lambda: root/'node'
        rea.environment = lambda node: {}
        rea.os.execvpe = lambda *a: launched.append(a)
        rea.os.chdir = lambda *a: None
        try:
            rea.main(['--version'])
        finally:
            rea.ROOT, rea.find_node, rea.environment, rea.os.execvpe, rea.os.chdir = old
            tmp.cleanup()
        return launched
    def test_wrong_package_name_not_launched(self):
        with self.assertRaises(ValueError):
            self.run_main({'name': 'some-other-package', 'version': rea.CONFIG['version']})
    def test_pinned_package_launched(self):
        launched = self.run_main({'name': rea.CONFIG['package'], 'version': rea.CONFIG['version']})
        self.assertEqual(len(launched), 1)
if __name__ == '__main__': unittest.main()

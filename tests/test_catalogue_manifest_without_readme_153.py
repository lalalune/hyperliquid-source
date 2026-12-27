import importlib, importlib.util, os, sys, tempfile, types, unittest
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
    fraction=lambda a, b: f'{a}/{b}', load_coverage=lambda *a: {}, summarize=lambda rows: {}))
c = load('catalogue')
def tree(items):
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    for item, files in items.items():
        d = root/'research'/'work-items'/item
        d.mkdir(parents=True)
        for f in files:
            (d/f).write_text('x\n')
    return tmp, root
class T(unittest.TestCase):
    def test_manifest_without_readme_not_counted(self):
        tmp, root = tree({'one': ['README.md', 'MANIFEST.sha256'],
                          'two': ['MANIFEST.sha256'],
                          'three': ['README.md']})
        with tmp:
            inv = c.implementation_inventory(root)
            self.assertEqual(inv['work_items'], 2)
            self.assertEqual(inv['work_item_manifests'], 1)
    def test_manifest_with_readme_counted(self):
        tmp, root = tree({'one': ['README.md', 'manifest.sha256'],
                          'two': ['README.md', 'MANIFEST.sha256']})
        with tmp:
            inv = c.implementation_inventory(root)
            self.assertEqual((inv['work_items'], inv['work_item_manifests']), (2, 2))
if __name__ == '__main__': unittest.main()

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
bp = types.ModuleType('byte_progress')
bp.fraction = lambda a, b: ''
bp.load_coverage = lambda *a: {}
bp.summarize = lambda rows: {}
sys.modules['byte_progress'] = bp
m = load('catalogue')
COMPONENTS = [{'id': 'alpha'}, {'id': 'beta'}]
class T(unittest.TestCase):
    def module_code(self, beta_start):
        with tempfile.TemporaryDirectory() as tmp:
            for name, start in (('alpha', 0x1000), ('beta', beta_start)):
                packet = Path(tmp) / 'research/work-items' / \
                    f'RE-001-node115-{name}-mapped-inventory'
                packet.mkdir(parents=True)
                (packet / 'inventory.tsv').write_text(
                    'start_va\tend_va\tsize\n'
                    f'{start:#x}\t{start + 16:#x}\t16\n')
            return m.module_code(Path(tmp), COMPONENTS, {'windows': []})
    def test_same_start_inventoried_by_two_components_is_refused(self):
        with self.assertRaises(ValueError):
            self.module_code(0x1000)
    def test_distinct_starts_still_count_for_each_component(self):
        code = self.module_code(0x2000)
        self.assertEqual(code['alpha'], {0x1000: (16, False)})
        self.assertEqual(code['beta'], {0x2000: (16, False)})
if __name__ == '__main__': unittest.main()

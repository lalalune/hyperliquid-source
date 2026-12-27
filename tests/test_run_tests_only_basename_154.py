import importlib, importlib.util, os, sys, unittest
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
m = load('run_tests')
FILES = [Path('/suite/test_a.py'), Path('/suite/test_b.py')]
class T(unittest.TestCase):
    def test_only_with_directory_is_not_basename_match(self):
        for name in ('elsewhere/test_a.py', '../test_a.py', '/elsewhere/test_a.py'):
            with self.assertRaises(ValueError, msg=name):
                m.select_files(FILES, only=[name])
    def test_plain_only_name_selected(self):
        self.assertEqual(m.select_files(FILES, only=['test_b.py', Path('test_a.py')]),
                         [Path('/suite/test_a.py'), Path('/suite/test_b.py')])
if __name__ == '__main__': unittest.main()

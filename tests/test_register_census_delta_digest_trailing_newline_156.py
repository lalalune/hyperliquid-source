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
m = load('register_census_delta')
class T(unittest.TestCase):
    def test_digest_with_trailing_newline_is_refused(self):
        with self.assertRaises(SystemExit):
            m._evidence({'research/a.json': 'a' * 64 + '\n'}, 'test')
    def test_exact_digest_still_validates(self):
        value = {'research/a.json': 'a' * 64}
        self.assertIs(m._evidence(value, 'test'), value)
if __name__ == '__main__': unittest.main()

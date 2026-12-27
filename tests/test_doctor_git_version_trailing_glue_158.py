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
m = load('doctor')
class T(unittest.TestCase):
    def test_glued_suffix_is_not_a_git_identity(self):
        self.assertFalse(m._identified('git', 'git version 2.44.0evil'))
    def test_plain_git_banner_still_identifies(self):
        self.assertTrue(m._identified('git', 'git version 2.44.0'))
if __name__ == '__main__': unittest.main()

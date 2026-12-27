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
    def test_unterminated_java_version_is_not_identity(self):
        self.assertFalse(m._identified('java', 'java version "21evil'))
    def test_canonical_openjdk_banner_still_identifies(self):
        self.assertTrue(m._identified(
            'java', 'openjdk version "21.0.3" 2024-04-16'))
if __name__ == '__main__': unittest.main()
